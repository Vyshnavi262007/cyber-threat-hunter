"""Dataset processing jobs: chunked, background, cancellable. Never needs a network connection."""
import logging
import threading
import traceback
from concurrent.futures import ThreadPoolExecutor

import numpy as np
import pandas as pd
from django.conf import settings
from django.db import close_old_connections, connection
from django.db.models import Q
from django.utils import timezone

from ml.dataset import DatasetError, count_rows, iter_clean_chunks
from ml.evaluation import binary_metrics, family_of, per_attack_recall
from ml.features import FEATURE_NAMES, build_features
from hunter.models import Dataset, NetworkFlow, ProcessingJob
from .common import get_model_service
from .pipeline import analyze_frame, persist_flows, rule_hits

log = logging.getLogger("hunter.jobs")
MAX_INVALID_ROW_SAMPLE = 200
INVALID_ROW_POLICY = ("Rows whose required numeric flow fields are missing, non-numeric, NaN or infinite cannot be scored. They are NOT stored, "
                      "NOT silently ignored: they are counted (invalid_rows), broken down by column (invalid_by_column) and the first "
                      "source row numbers are listed (invalid_row_numbers_sample; 1-based data rows, header excluded). Malformed CSV "
                      "structure (wrong field count) stops the job as FAILED instead of skipping records.")
_pool = ThreadPoolExecutor(max_workers=2, thread_name_prefix="dataset-job")


def submit(job_id, inline=False):
    if inline:                                   # used by tests / management command
        return run_job(job_id)
    _pool.submit(run_job, job_id)


def mark_interrupted_jobs():
    """After a restart no worker survives: flag stale running jobs instead of leaving them 'running' forever."""
    n = ProcessingJob.objects.filter(status__in=["running", "queued"]).update(status="failed", error="Interrupted by backend restart.",
                                                                              finished_at=timezone.now())
    return n


def run_job(job_id):
    close_old_connections()
    job = ProcessingJob.objects.select_related("dataset").get(pk=job_id)
    ds = job.dataset
    p = job.params
    try:
        # A queued task may be cancelled before a worker thread starts it.
        if job.cancel_requested:
            ProcessingJob.objects.filter(pk=job.pk).update(status="cancelled", stage="cancelled", finished_at=timezone.now())
            Dataset.objects.filter(pk=ds.pk, status="processing").update(status="valid")
            return
        ms = get_model_service()
        if not ms.available:
            raise RuntimeError("No trained model artifacts found in ml/artifacts. Run train_model.bat first.")
        job.status, job.stage, job.started_at = "running", "counting rows", timezone.now()
        job.rows_total = count_rows(ds.stored_path)
        job.save()
        ds.status = "processing"; ds.save(update_fields=["status"])
        budget = [int(p.get("max_incidents", settings.MAX_JOB_INCIDENTS))]
        run_agents = p.get("run_agents", True)
        chunk_size = int(p.get("chunk_size", 50_000))
        max_rows = int(p["max_rows"]) if p.get("max_rows") else None
        agg = {"rows": 0, "dropped_invalid": 0, "duplicate_rows": 0, "source_rows_sampled": 0,
               "attack_flagged": 0, "anomaly_flagged": 0, "rule_flagged": 0,
               "alerts_created": 0, "alerts_updated": 0, "workflows": 0, "high_risk": 0, "families": {},
               "ground_truth_categories": {}, "clusters_skipped_budget": 0, "stored_flows": 0,
               "invalid_by_column": {}, "invalid_row_numbers_sample": []}
        y, sc, labels = [], [], []
        has_ml_sup = ms.status()["supervised"]
        rng = np.random.default_rng(0)
        for chunk, rep in iter_clean_chunks(ds.stored_path, chunk_size, max_rows=max_rows):
            ProcessingJob.objects.filter(pk=job.pk).update(stage="scoring & analysing")
            if ProcessingJob.objects.filter(pk=job.pk, cancel_requested=True).exists():
                job.status = "cancelled"; break
            agg["source_rows_sampled"] += rep["rows_in"]
            agg["duplicate_rows"] += rep.get("rows_duplicate", 0)
            agg["dropped_invalid"] += rep["rows_dropped_invalid"]
            for col, cnt in rep.get("invalid_by_column", {}).items():
                agg["invalid_by_column"][col] = agg["invalid_by_column"].get(col, 0) + cnt
            room = MAX_INVALID_ROW_SAMPLE - len(agg["invalid_row_numbers_sample"])
            if room > 0:
                agg["invalid_row_numbers_sample"].extend(rep.get("invalid_row_numbers", [])[:room])
            if chunk.empty:
                continue
            X, ctx = build_features(chunk)
            sc_df = ms.score_features(X.reset_index(drop=True))
            frame = X.reset_index(drop=True).copy()
            frame["dst_port"] = chunk["Destination Port"].astype(int).to_numpy()
            frame["src_ip"] = chunk["Source IP"].to_numpy() if "Source IP" in chunk else None
            frame["dst_ip"] = chunk["Destination IP"].to_numpy() if "Destination IP" in chunk else None
            frame["src_port"] = pd.to_numeric(chunk["Source Port"], errors="coerce").to_numpy() if "Source Port" in chunk else np.nan
            frame["protocol"] = pd.to_numeric(chunk["Protocol"], errors="coerce").to_numpy() if "Protocol" in chunk else np.nan
            frame["start_ts"] = pd.to_datetime(chunk["Timestamp"], errors="coerce", utc=True).astype("int64").div(1e9).where(
                pd.to_datetime(chunk["Timestamp"], errors="coerce", utc=True).notna()).to_numpy() if "Timestamp" in chunk else np.nan
            frame["label"] = chunk["Label"].to_numpy() if "Label" in chunk else None
            frame["total_packets_"] = X["total_packets"].to_numpy()
            for c in sc_df.columns:
                frame[c] = sc_df[c].to_numpy()
            n = len(frame)
            agg["rows"] += n
            agg["attack_flagged"] += int(frame.get("attack_flag", pd.Series(False)).sum())
            agg["anomaly_flagged"] += int(frame.get("anomaly_flag", pd.Series(False)).sum())
            if "predicted_family" in frame:
                for k, v in frame.loc[frame.attack_flag, "predicted_family"].value_counts().items():
                    agg["families"][k] = agg["families"].get(k, 0) + int(v)
            if "Label" in chunk and has_ml_sup:
                y.append((chunk["Label"].astype(str).str.upper() != "BENIGN").to_numpy().astype(np.int8))
                sc.append(frame["attack_score"].to_numpy(dtype="float32"))
                labels.append(chunk["Label"].astype(str).to_numpy())
            # Run explicit behavioural rules independently of the optional agent workflow.
            # A user disabling agents must not silently disable rule-based detection.
            frame["rule_flag"] = False
            if "src_ip" in frame and frame["src_ip"].notna().any():
                rule_map = rule_hits(frame)
                frame.loc[frame["src_ip"].isin(rule_map.keys()), "rule_flag"] = True
            flagged_mask = (frame.get("attack_flag", False) | frame.get("anomaly_flag", False) | frame["rule_flag"])
            flagged = frame[flagged_mask] if not isinstance(flagged_mask, bool) else frame.iloc[0:0]
            agg["rule_flagged"] += int(frame["rule_flag"].sum())
            has_ip = "src_ip" in frame and frame["src_ip"].notna().any()
            cand_idx = []
            if run_agents and (len(flagged) or has_ip):     # rule hits need no ML flag
                r = analyze_frame(frame, mode="dataset", source_type="dataset", trigger="dataset_job", scope_id=str(ds.id), dataset=ds,
                                  job=job, user=job.created_by, incident_budget=budget, max_clusters=len(frame))
                cand_idx = r["candidate_idx"]
                frame["rule_flag"] = False
                frame.loc[r["rule_idx"], "rule_flag"] = True
                for k in ("alerts_created", "alerts_updated", "workflows", "high_risk", "clusters_skipped_budget"):
                    agg[k] += r[k]
            if "Label" in chunk:
                labels_count = chunk["Label"].astype(str).str.strip().value_counts()
                for label, count in labels_count.items():
                    if str(label).upper() != "BENIGN":
                        fam = family_of(str(label))
                        agg["ground_truth_categories"][fam] = agg["ground_truth_categories"].get(fam, 0) + int(count)
            # Persist every scored row. UI pagination is only a preview; it must not define stored/exported results.
            agg["stored_flows"] += persist_flows(frame, mode="dataset", dataset=ds, job=job)
            ProcessingJob.objects.filter(pk=job.pk).update(rows_processed=agg["rows"], progress=min(0.99, agg["rows"] / max(job.rows_total, 1)),
                                                           summary={**agg, "partial": True})
        job.refresh_from_db()
        was_cancelled = bool(job.cancel_requested or job.status == "cancelled")
        summary = dict(agg)
        summary["partial"] = was_cancelled
        summary["benign_predictions"] = agg["rows"] - agg["attack_flagged"]
        summary["suspicious_flows"] = NetworkFlow.objects.filter(job=job).filter(
            Q(attack_flag=True) | Q(anomaly_flag=True) | Q(rule_flag=True)).count()
        summary["valid_rows"] = agg["rows"]
        summary["invalid_rows"] = agg["dropped_invalid"]
        summary["total_source_rows"] = job.rows_total
        summary["stored_rows"] = agg["stored_flows"]
        summary["preview_limit"] = 10
        summary["max_rows_limit_applied"] = bool(max_rows)
        summary["source_rows_sampled"] = agg["source_rows_sampled"]
        summary["duplicate_rows"] = agg["duplicate_rows"]
        summary["complete_dataset_processed"] = (max_rows is None and agg["source_rows_sampled"] == job.rows_total)
        summary["unaccounted_source_rows"] = max(0, job.rows_total - agg["source_rows_sampled"])
        summary["invalid_row_policy"] = INVALID_ROW_POLICY
        summary["source_rows_reconciled"] = bool(max_rows is not None or agg["rows"] + agg["dropped_invalid"] == agg["source_rows_sampled"])
        summary["storage_note"] = "Every successfully scored row is stored. Table pagination limits only the displayed preview; CSV/JSON exports read the complete job result set."
        from hunter.models import ThreatAlert, AgentRun
        levels = ("Low", "Medium", "High", "Critical")
        summary["findings_by_severity"] = {level: 0 for level in levels}
        for output in AgentRun.objects.filter(workflow__job=job, agent_id="risk_assessment").values_list("output", flat=True):
            level = (output or {}).get("severity")
            if level in summary["findings_by_severity"]:
                summary["findings_by_severity"][level] += 1
        observed_alerts = ThreatAlert.objects.filter(Q(job=job) | Q(observed_jobs=job)).distinct()
        summary["alerts_by_severity"] = {level: observed_alerts.filter(severity=level).count() for level in levels}
        summary["alerts_total"] = observed_alerts.count()
        from hunter.models import Investigation
        observed_investigations = Investigation.objects.filter(alert__in=observed_alerts)
        summary["investigations_total"] = observed_investigations.count()
        summary["active_investigations"] = observed_investigations.exclude(status="closed").count()
        if y and np.concatenate(y).sum() > 0 and (np.concatenate(y) == 0).any():
            yy, ss, ll = np.concatenate(y), np.concatenate(sc), np.concatenate(labels)
            thr = ms.status()["attack_threshold"]
            summary["ground_truth_metrics"] = binary_metrics(yy, ss, thr)
            summary["per_attack_recall"] = per_attack_recall(ll, ss, thr)
            summary["metrics_note"] = ("Computed on THIS file's labels with the saved validation-tuned threshold. If the file is part of the "
                                       "CICIDS2017 data the model was trained on, these numbers are optimistic (see evaluation_report.json "
                                       "for the held-out test results).")
        elif y:
            summary["ground_truth_metrics"] = None
            summary["metrics_note"] = "File has labels but only one class; precision/recall/AUC are undefined (false-positive count only)."
            summary["false_positives_on_benign"] = int((np.concatenate(sc) > ms.status()["attack_threshold"]).sum())
        if was_cancelled:
            job.status = "cancelled"
            job.stage = "cancelled"
            ds.status = "valid"
        else:
            if max_rows is None:
                stale = ProcessingJob.objects.filter(dataset=ds, status__in=["failed", "cancelled"]).exclude(pk=job.pk)
                removed = NetworkFlow.objects.filter(job__in=stale).delete()[0]
                summary["superseded_partial_flows_removed"] = removed      # partial output of earlier failed/cancelled runs of the SAME dataset
            job.status = "completed"
            job.progress = 1.0
            job.stage = "done"
            ds.status = "processed"
        job.rows_processed, job.summary, job.finished_at = agg["rows"], summary, timezone.now()
        job.save()
        ds.row_count = job.rows_total if not was_cancelled else ds.row_count
        ds.save(update_fields=["status", "row_count"])
    except (DatasetError, RuntimeError, ValueError, OSError) as e:
        _fail(job, ds, f"{type(e).__name__}: {e}")
    except Exception as e:                       # unexpected: keep details in the log, short message for the user
        log.error("job %s crashed at stage=%r rows_processed=%s\n%s", job_id, ProcessingJob.objects.filter(pk=job_id).values_list("stage", flat=True).first(),
                  ProcessingJob.objects.filter(pk=job_id).values_list("rows_processed", flat=True).first(), traceback.format_exc())
        _fail(job, ds, f"Unexpected error ({type(e).__name__}: {str(e)[:200]}); see backend log. Rows already scored are kept.")
    finally:
        connection.close()


def _fail(job, ds, msg):
    ProcessingJob.objects.filter(pk=job.pk).update(status="failed", error=msg, finished_at=timezone.now(), stage="failed")
    Dataset.objects.filter(pk=ds.pk).update(status="failed")
