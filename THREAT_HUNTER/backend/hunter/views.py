"""REST API for datasets, jobs, flows, agents, alerts, investigations, monitoring, cloud and settings."""
import csv
import io
import json
import hashlib
import logging
import os
import re
import uuid
from datetime import timedelta
from pathlib import Path

import numpy as np
import pandas as pd
from django.conf import settings
from django.contrib.auth import authenticate
from django.db import transaction
from django.db.models import Count, Q
from django.http import HttpResponse, StreamingHttpResponse
from django.utils import timezone
from django.utils.dateparse import parse_date, parse_datetime
from rest_framework import status
from rest_framework.authtoken.models import Token
from rest_framework.negotiation import BaseContentNegotiation
from rest_framework.permissions import AllowAny
from rest_framework.response import Response
from rest_framework.throttling import ScopedRateThrottle
from rest_framework.views import APIView

from agents import agent_catalog
from agents.reports import render_html, render_markdown
from agents.threat_intel import NOT_CONFIGURED
from capture.providers import capabilities, list_interfaces
from integrations.cloud.providers import PROVIDERS, make_event
from ml.dataset import DatasetError, inspect_csv
from ml.features import FEATURE_NAMES, REQUIRED_COLUMNS, build_features
from . import models as M
from .permissions import ROLE_ADMIN, role_of
from .services import cloud as cloud_svc
from .services import evaluation as evaluation_svc
from .services import threat_intel as threat_intel_svc
from .services import jobs as jobs_svc
from .services.common import audit, get_llm, get_model_service, get_ti_service
from .services.eventbus import bus
from .services.monitoring import list_pcaps, manager
from .services.pipeline import analyze_frame
from .services.registry import sync_model_registry

log = logging.getLogger("hunter.views")


def err(msg, code=400, details=None):
    b = {"error": msg}
    if details is not None:
        b["details"] = details
    return Response(b, status=code)


def paginate(request, qs, fn, default=25, maximum=200):
    try:
        size = min(max(int(request.query_params.get("page_size", default)), 1), maximum)
        page = max(int(request.query_params.get("page", 1)), 1)
    except ValueError:
        size, page = default, 1
    total = qs.count()
    items = list(qs[(page - 1) * size: page * size])
    return {"count": total, "page": page, "page_size": size, "results": [fn(i) for i in items]}


def apply_dates(qs, request, field):
    p = request.query_params
    if p.get("date_from") and parse_date(p["date_from"]):
        qs = qs.filter(**{f"{field}__date__gte": parse_date(p["date_from"])})
    if p.get("date_to") and parse_date(p["date_to"]):
        qs = qs.filter(**{f"{field}__date__lte": parse_date(p["date_to"])})
    return qs


# ---------------------------------------------------------------- auth
class LoginView(APIView):
    permission_classes = [AllowAny]
    authentication_classes = []
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "login"

    def post(self, request):
        u = authenticate(username=str(request.data.get("username", ""))[:150], password=str(request.data.get("password", ""))[:256])
        if not u:
            return err("Invalid credentials.", 401)
        ttl_hours = max(1, int(getattr(settings, "AUTH_TOKEN_TTL_HOURS", 24)))
        tok = Token.objects.filter(user=u).first()
        if tok and tok.created < timezone.now() - timedelta(hours=ttl_hours):
            tok.delete()
        tok, _ = Token.objects.get_or_create(user=u)
        audit(u.username, "login", remote=request.META.get("REMOTE_ADDR", ""))
        return Response({"token": tok.key, "username": u.username, "role": role_of(u)})


class LogoutView(APIView):
    def post(self, request):
        Token.objects.filter(user=request.user).delete()
        return Response({"ok": True})


class MeView(APIView):
    def get(self, request):
        return Response({"username": request.user.username, "role": role_of(request.user)})


# ---------------------------------------------------------------- datasets
def ds_json(d):
    return {"id": d.id, "name": d.name, "filename": d.original_filename, "origin": d.origin, "size_bytes": d.size_bytes, "row_count": d.row_count,
            "has_label": d.has_label, "has_ip": d.has_ip, "status": d.status, "validation": d.validation, "created_at": d.created_at,
            "latest_job": (lambda j: job_json(j) if j else None)(d.jobs.first())}


def job_json(j):
    duration_ms = round((j.finished_at - j.started_at).total_seconds() * 1000, 2) if j.started_at and j.finished_at else None
    return {"id": j.id, "dataset_id": j.dataset_id, "status": j.status, "stage": j.stage, "progress": round(j.progress, 4),
            "rows_total": j.rows_total, "rows_processed": j.rows_processed, "summary": j.summary, "error": j.error, "params": j.params,
            "cancel_requested": j.cancel_requested, "created_at": j.created_at, "started_at": j.started_at, "finished_at": j.finished_at, "duration_ms": duration_ms}


def _register(path: Path, name, origin, user):
    max_b = settings.MAX_UPLOAD_MB * 1024 * 1024 if origin == "upload" else None
    try:
        info = inspect_csv(path, max_b)
        status_, val = "valid", {"ok": True, "missing_required": [], "columns": len(info["columns"])}
    except DatasetError as e:
        info, status_, val = {"size_bytes": path.stat().st_size if path.exists() else 0, "columns": [], "has_label": False, "has_ip": False}, "invalid", {"ok": False, "errors": [str(e)]}
    if status_ == "valid" and info["missing_required"]:
        status_, val = "invalid", {"ok": False, "missing_required": info["missing_required"],
                                   "errors": [f"Missing required columns: {info['missing_required']}"], "required": REQUIRED_COLUMNS}
    return M.Dataset.objects.create(name=name, original_filename=name, stored_path=str(path), origin=origin, size_bytes=info["size_bytes"],
                                    columns=info["columns"][:200], has_label=info["has_label"], has_ip=info["has_ip"], status=status_,
                                    validation=val, uploaded_by=user if user.pk else None)


class DatasetListView(APIView):
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "heavy"

    def get(self, request):
        return Response(paginate(request, M.Dataset.objects.all(), ds_json))

    def post(self, request):
        f = request.FILES.get("file")
        if not f:
            return err("Upload a CSV with form field 'file'.")
        name = re.sub(r"[^A-Za-z0-9._-]", "_", Path(f.name).name)[:120]
        if not name.lower().endswith(".csv"):
            return err("Only .csv files are accepted.")
        if f.size > settings.MAX_UPLOAD_MB * 1024 * 1024:
            return err(f"File exceeds the {settings.MAX_UPLOAD_MB} MB upload limit.", 413)
        settings.UPLOAD_DIR.mkdir(parents=True, exist_ok=True)
        dest = settings.UPLOAD_DIR / f"{uuid.uuid4().hex}_{name}"
        with open(dest, "wb") as out:
            for chunk in f.chunks():
                out.write(chunk)
        d = _register(dest, name, "upload", request.user)
        if d.status == "invalid":
            dest.unlink(missing_ok=True)
        audit(request, "dataset_upload", "dataset", d.id, name=name, size=f.size, status=d.status)
        return Response(ds_json(d), status=201 if d.status == "valid" else 422)


class ServerFilesView(APIView):
    """CSV files already on the server (data/, data/MachineLearningCVE/, uploads). Names only - never arbitrary paths."""
    def get(self, request):
        out = []
        for dd in settings.DATASET_SEARCH_DIRS:
            if Path(dd).is_dir():
                for f in sorted(Path(dd).glob("*.csv")):
                    out.append({"name": f.name, "size_bytes": f.stat().st_size, "dir": Path(dd).name})
        return Response({"files": out})

    def post(self, request):
        name = Path(str(request.data.get("name", ""))).name
        for dd in settings.DATASET_SEARCH_DIRS:
            p = Path(dd) / name
            if p.is_file() and p.suffix.lower() == ".csv":
                d = _register(p, name, "server_file", request.user)
                audit(request, "dataset_select", "dataset", d.id, name=name)
                return Response(ds_json(d), status=201 if d.status == "valid" else 422)
        return err("File not found in the server dataset folders.", 404)


class DatasetDetailView(APIView):
    def get(self, request, pk):
        d = M.Dataset.objects.filter(pk=pk).first()
        return Response(ds_json(d)) if d else err("Not found.", 404)


class DatasetProcessView(APIView):
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "heavy"

    def post(self, request, pk):
        d = M.Dataset.objects.filter(pk=pk).first()
        if not d:
            return err("Not found.", 404)
        if d.status == "invalid":
            return err("Dataset failed validation and cannot be processed.", 422, d.validation)
        if M.ProcessingJob.objects.filter(dataset=d, status__in=["queued", "running"]).exists():
            return err("This dataset is already being processed.", 409)
        if not get_model_service().available:
            return err("No trained model artifacts found. Run train_model.bat first.", 503)
        try:
            max_rows = int(request.data["max_rows"]) if request.data.get("max_rows") not in (None, "") else None
            max_incidents = int(request.data.get("max_incidents", settings.MAX_JOB_INCIDENTS))
            if max_rows is not None and max_rows < 1:
                return err("Max rows must be a positive integer, or left blank for the full dataset.")
            if max_incidents < 0:
                return err("Max incidents cannot be negative.")
            params = {"chunk_size": min(max(int(request.data.get("chunk_size", 50000)), 1000), 200000),
                      "run_agents": bool(request.data.get("run_agents", True)),
                      "max_rows": max_rows,
                      "max_incidents": min(max_incidents, 1000)}
        except (TypeError, ValueError):
            return err("Invalid processing parameters.")
        job = M.ProcessingJob.objects.create(dataset=d, params=params, created_by=request.user if request.user.pk else None)
        audit(request, "dataset_process", "job", job.id, dataset=d.id, **params)
        jobs_svc.submit(job.id, inline=bool(getattr(settings, "JOBS_INLINE", False)))
        job.refresh_from_db()
        return Response(job_json(job), status=202)


class JobListView(APIView):
    def get(self, request):
        qs = M.ProcessingJob.objects.select_related("dataset")
        if request.query_params.get("dataset"):
            qs = qs.filter(dataset_id=request.query_params["dataset"])
        return Response(paginate(request, qs, job_json, default=50, maximum=200))


class JobDetailView(APIView):
    def get(self, request, pk):
        j = M.ProcessingJob.objects.filter(pk=pk).first()
        return Response(job_json(j)) if j else err("Not found.", 404)


class JobCancelView(APIView):
    def post(self, request, pk):
        job = M.ProcessingJob.objects.filter(pk=pk).first()
        if not job:
            return err("Job not found.", 404)
        if job.status not in ("queued", "running"):
            return err(f"Job cannot be cancelled because it is {job.status}.", 409)
        updated = M.ProcessingJob.objects.filter(pk=pk, status__in=["queued", "running"], cancel_requested=False).update(cancel_requested=True)
        audit(request, "job_cancel", "job", pk, accepted=bool(updated))
        job.refresh_from_db()
        return Response({"cancel_requested": bool(job.cancel_requested), "status": job.status,
                         "message": "Cancellation requested; the worker will stop at the next safe chunk boundary."},
                        status=202 if job.cancel_requested else 200)


class JobExportView(APIView):
    """Stream every scored flow for a job; page sizes and UI previews never truncate exports."""
    def get(self, request, pk):
        j = M.ProcessingJob.objects.filter(pk=pk).first()
        if not j:
            return err("Not found.", 404)
        fmt = request.query_params.get("format", "csv").lower()
        flows = M.NetworkFlow.objects.filter(job=j).order_by("id")
        observed_alerts = M.ThreatAlert.objects.filter(Q(job=j) | Q(observed_jobs=j)).distinct()
        observed_investigations = M.Investigation.objects.filter(alert__in=observed_alerts).distinct()
        if fmt == "json":
            def json_stream():
                yield '{"job":'
                yield json.dumps(job_json(j), default=str)
                yield ',"alerts":['
                first = True
                for a in M.ThreatAlert.objects.filter(Q(job=j) | Q(observed_jobs=j)).distinct().iterator(chunk_size=500):
                    if not first: yield ','
                    first = False
                    yield json.dumps(alert_json(a), default=str)
                yield '],"investigations":['
                first = True
                for inv in observed_investigations.select_related("alert", "workflow").prefetch_related("notes", "observed_workflows__job").iterator(chunk_size=250):
                    if not first: yield ','
                    first = False
                    yield json.dumps(inv_json(inv, True), default=str)
                yield '],"flows":['
                first = True
                for f in flows.iterator(chunk_size=1000):
                    if not first: yield ','
                    first = False
                    yield json.dumps(flow_json(f), default=str)
                yield ']}'
            return StreamingHttpResponse(json_stream(), content_type="application/json",
                                         headers={"Content-Disposition": f'attachment; filename="job_{j.id}_complete.json"'})
        def csv_stream():
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["dataset_id", "job_id", "flow_id", "dst_port", "src_ip", "dst_ip", "src_port", "protocol", "anomaly_score", "anomaly_flag", "attack_score", "attack_flag", "rule_flag", "predicted_family", "ground_truth", "features_json"])
            yield buf.getvalue(); buf.seek(0); buf.truncate(0)
            for f in flows.iterator(chunk_size=1000):
                writer.writerow([j.dataset_id, j.id, f.id, f.destination_port, f.source_ip or "", f.destination_ip or "", f.source_port or "", f.protocol or "", f.anomaly_score, f.anomaly_flag, f.attack_score, f.attack_flag, f.rule_flag, f.predicted_family, f.ground_truth_label, json.dumps(f.features, separators=(",", ":"))])
                yield buf.getvalue(); buf.seek(0); buf.truncate(0)
        return StreamingHttpResponse(csv_stream(), content_type="text/csv; charset=utf-8",
                                     headers={"Content-Disposition": f'attachment; filename="job_{j.id}_complete.csv"'})


# ---------------------------------------------------------------- flows / model
def flow_json(f):
    return {"id": f.id, "mode": f.mode, "created_at": f.created_at, "flow_start": f.flow_start, "source_ip": f.source_ip, "destination_ip": f.destination_ip,
            "source_port": f.source_port, "destination_port": f.destination_port, "protocol": f.protocol, "anomaly_score": f.anomaly_score,
            "anomaly_flag": f.anomaly_flag, "rule_flag": f.rule_flag, "attack_score": f.attack_score, "attack_flag": f.attack_flag, "predicted_family": f.predicted_family,
            "ground_truth_label": f.ground_truth_label, "features": f.features, "job_id": f.job_id, "session_id": f.session_id}


class FlowListView(APIView):
    def get(self, request):
        p, qs = request.query_params, M.NetworkFlow.objects.all()
        for k, f in (("mode", "mode"), ("job", "job_id"), ("session", "session_id"), ("dataset", "dataset_id"), ("family", "predicted_family")):
            if p.get(k):
                qs = qs.filter(**{f: p[k]})
        if p.get("flagged") in ("1", "true"):
            qs = qs.filter(Q(attack_flag=True) | Q(anomaly_flag=True) | Q(rule_flag=True))
        if p.get("ip"):
            qs = qs.filter(Q(source_ip=p["ip"]) | Q(destination_ip=p["ip"])) if re.fullmatch(r"[0-9a-fA-F:.]{3,45}", p["ip"]) else qs.none()
        if p.get("port") and p["port"].isdigit():
            qs = qs.filter(destination_port=int(p["port"]))
        qs = apply_dates(qs, request, "created_at")
        return Response(paginate(request, qs.order_by("-id"), flow_json))


class PredictView(APIView):
    read_only_post = True
    """POST {"flows":[raw CICIDS-style rows]} -> model outputs, nothing stored."""
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "heavy"

    def post(self, request):
        rows = request.data.get("flows") if isinstance(request.data, dict) else None
        if not isinstance(rows, list) or not rows or len(rows) > 1000:
            return err("'flows' must be a list of 1-1000 raw flow objects.")
        ms = get_model_service()
        if not ms.available:
            return err("Model artifacts not available.", 503)
        try:
            df = pd.DataFrame([{str(k).strip(): v for k, v in r.items()} for r in rows])
            miss = [c for c in REQUIRED_COLUMNS if c not in df.columns]
            if miss:
                return err("Missing required fields.", 422, miss)
            df[REQUIRED_COLUMNS] = df[REQUIRED_COLUMNS].apply(pd.to_numeric, errors="coerce")
            if not np.isfinite(df[REQUIRED_COLUMNS].to_numpy(dtype=float)).all():
                return err("All required fields must be finite numbers.", 422)
            X, _c, sc = ms.score_raw(df)
        except (ValueError, TypeError, AttributeError) as e:
            return err("Invalid flow data.", 422, str(e)[:200])
        out = json.loads(sc.reset_index(drop=True).to_json(orient="records"))
        return Response({"predictions": out, "score_semantics": "attack_score and anomaly_score are ranking scores, not calibrated probabilities.", "model": ms.status()})


class ModelsView(APIView):
    def get(self, request):
        if not M.ModelVersion.objects.exists():
            sync_model_registry()
        return Response({"models": [{"id": m.id, "name": m.name, "kind": m.kind, "algorithm": m.algorithm, "version": m.version, "active": m.is_active,
                                     "metrics": m.metrics, "registered_at": m.registered_at} for m in M.ModelVersion.objects.all()],
                         "service": get_model_service().status()})


def evaluation_json(e, detail=False):
    d = {"id": e.id, "status": e.status, "dataset": {"id": e.dataset_id, "name": e.dataset.name,
         "rows": e.dataset.row_count, "features": e.dataset.feature_count, "sha256": e.dataset.sha256},
         "model_name": e.model_name, "model_version": e.model_version_label, "model_hash": e.model_hash,
         "metrics": e.metrics, "split_details": e.split_details, "threshold_method": e.threshold_method,
         "imbalance_strategy": e.imbalance_strategy, "training_duration_seconds": e.training_duration_seconds,
         "evaluation_duration_seconds": e.evaluation_duration_seconds, "reliability_warnings": e.reliability_warnings,
         "error": e.error, "created_at": e.created_at, "started_at": e.started_at, "finished_at": e.finished_at}
    if detail: d.update({"result": e.result, "curves": e.curves, "confusion_matrix": e.confusion_matrix,
                         "feature_importance": e.feature_importance})
    return d


class ModelEvaluationView(APIView):
    """GET history; POST an uploaded labelled CSV for background evaluation."""
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "heavy"
    def get(self, request):
        qs = M.ModelEvaluation.objects.filter(owner=request.user).select_related("dataset")
        if request.query_params.get("id"):
            e = qs.filter(pk=request.query_params["id"]).first()
            return Response(evaluation_json(e, True)) if e else err("Evaluation not found.",404)
        if qs.exists(): return Response({"evaluations":[evaluation_json(e) for e in qs[:100]]})
        # Preserve visibility of the legacy report; it is explicitly labelled as a legacy artifact.
        p = Path(settings.ML_ARTIFACTS_DIR) / "evaluation_report.json"
        if p.is_file():
            report=json.loads(p.read_text(encoding="utf-8")); report["source"]="legacy_saved_artifact"; return Response(report)
        return Response({"evaluations":[],"message":"No evaluations have been run yet."})
    def post(self, request):
        f=request.FILES.get("file")
        if not f: return err("Upload a labelled CSV using form field 'file'.")
        if not f.name.lower().endswith('.csv'): return err("Only CSV files are accepted.")
        if f.size > settings.MAX_UPLOAD_MB*1024*1024: return err("File exceeds upload limit.",413)
        settings.UPLOAD_DIR.mkdir(parents=True,exist_ok=True)
        name=re.sub(r"[^A-Za-z0-9._-]","_",Path(f.name).name)[:120]
        dest=settings.UPLOAD_DIR/(uuid.uuid4().hex+'_eval_'+name)
        h=hashlib.sha256(); size=0
        with open(dest,'wb') as out:
            for chunk in f.chunks(): h.update(chunk); size+=len(chunk); out.write(chunk)
        try:
            from ml.dataset import inspect_csv, count_rows, DatasetError
            info=inspect_csv(dest,settings.MAX_UPLOAD_MB*1024*1024)
            if info['missing_required']: raise ValueError(f"Missing required CICIDS flow fields: {info['missing_required']}")
            if not info['has_label']: raise ValueError("A 'Label' column is required for supervised evaluation.")
            header=info['columns']; rows=count_rows(dest)
            if rows<100: raise ValueError('At least 100 rows are required.')
        except Exception as exc:
            dest.unlink(missing_ok=True); return err(f"Dataset validation failed: {str(exc)[:250]}",422)
        ds=M.EvaluationDataset.objects.create(owner=request.user,name=name,original_filename=name,stored_path=str(dest),sha256=h.hexdigest(),size_bytes=size,row_count=rows,feature_count=0,columns=header[:500])
        e=M.ModelEvaluation.objects.create(owner=request.user,dataset=ds,model_name='Evaluation suite',threshold_method=str(request.data.get('threshold_method','max_f1'))[:50],imbalance_strategy='train-only comparison')
        if e.threshold_method not in ('max_f1','min_fpr_for_recall','recall_for_precision','target_fpr'):
            ds.delete(); return err('Unsupported threshold method.',422)
        evaluation_svc.submit(e.id)
        audit(request,'model_evaluation_started','model_evaluation',e.id,dataset=ds.id)
        return Response(evaluation_json(e),status=202)


class ModelEvaluationDetailView(APIView):
    def get(self,request,pk):
        e=M.ModelEvaluation.objects.filter(owner=request.user,pk=pk).select_related('dataset').first()
        return Response(evaluation_json(e,True)) if e else err('Evaluation not found.',404)


class ModelEvaluationExportView(APIView):
    def get(self,request,pk):
        e=M.ModelEvaluation.objects.filter(owner=request.user,pk=pk).select_related('dataset').first()
        if not e:return err('Evaluation not found.',404)
        fmt=request.query_params.get('format','json').lower()
        if fmt == 'pdf' and e.status != 'completed':
            return err('PDF export is available after the evaluation has completed.', 409)
        if fmt=='csv':
            buf=io.StringIO(); w=csv.writer(buf); w.writerow(['model','partition','metric','value'])
            for model,rec in (e.result.get('models') or {}).items():
                for part in ('train','validation','test'):
                    for k,v in (rec.get(part) or {}).items():
                        if isinstance(v,(int,float)) or v is None:w.writerow([model,part,k,v])
            response=HttpResponse(buf.getvalue(),content_type='text/csv'); response['Content-Disposition']=f'attachment; filename="evaluation_{e.id}.csv"'; return response
        if fmt == 'pdf':
            try:
                from .services.pdf_export import render_evaluation_pdf
                payload = render_evaluation_pdf(e)
            except RuntimeError as exc:
                return err(str(exc), 503)
            except Exception:
                log.exception("evaluation PDF export failed for evaluation %s", e.id)
                return err("Could not generate this evaluation PDF.", 500)
            response = HttpResponse(payload, content_type='application/pdf')
            response['Content-Disposition'] = f'attachment; filename="evaluation_{e.id}.pdf"'
            return response
        if fmt!='json':return err('Supported formats: json, csv, pdf.')
        return Response(evaluation_json(e,True))


class ModelEvaluationCompareView(APIView):
    def get(self,request):
        ids=request.query_params.get('ids','')
        try: wanted=[int(x) for x in ids.split(',') if x.strip()]
        except ValueError:return err('ids must be comma-separated evaluation IDs.')
        if len(wanted)<2 or len(wanted)>10:return err('Compare between 2 and 10 evaluations.')
        rows=list(M.ModelEvaluation.objects.filter(owner=request.user,pk__in=wanted,status='completed').select_related('dataset'))
        if len(rows)!=len(set(wanted)):return err('One or more evaluations are unavailable.',404)
        return Response({'evaluations':[evaluation_json(e,True) for e in rows]})


class ModelVersionCompareView(APIView):
    def get(self,request):
        ids=request.query_params.get('ids','')
        try: wanted=[int(x) for x in ids.split(',') if x.strip()]
        except ValueError:return err('ids must be comma-separated model-version IDs.')
        if len(wanted)<2 or len(wanted)>10:return err('Compare between 2 and 10 model versions.')
        versions=list(M.ModelVersion.objects.filter(pk__in=wanted))
        if len(versions)!=len(set(wanted)):return err('One or more model versions are unavailable.',404)
        return Response({'versions':[{'id':m.id,'name':m.name,'kind':m.kind,'algorithm':m.algorithm,'version':m.version,
            'active':m.is_active,'metrics':m.metrics,'registered_at':m.registered_at,
            'evaluation_ids':list(m.evaluations.values_list('id',flat=True))} for m in versions]})


class ExplainPredictionView(APIView):
    def get(self,request):
        qs=M.PredictionExplanation.objects.filter(owner=request.user)
        if request.query_params.get('flow_id'): qs=qs.filter(flow_id=request.query_params['flow_id'])
        return Response({'explanations':[{'id':x.id,'model_name':x.model_name,'method':x.method,'explanation':x.explanation,'limitations':x.limitations,'created_at':x.created_at} for x in qs[:100]]})
    def post(self,request):
        if request.data.get('evaluation_id') is not None:
            e=M.ModelEvaluation.objects.filter(owner=request.user,pk=request.data.get('evaluation_id'),status='completed').first()
            if not e:return err('Completed evaluation not found.',404)
            try: sample_index=int(request.data.get('sample_index',0))
            except (TypeError,ValueError):return err('sample_index must be an integer.',422)
            selected=None
            for model_result in (e.result.get('models') or {}).values():
                shap=model_result.get('shap_global') or {}
                if shap.get('status')=='available':
                    selected=next((x for x in shap.get('local_examples',[]) if x.get('sample_index')==sample_index),None)
                    if selected:break
            if not selected:return err('A SHAP local explanation is unavailable for this model or sample. Enable compatible TreeSHAP and rerun evaluation.',409)
            limitations='Validation-row explanation; contributions describe model association, not causation. This is not a production alert prediction.'
            x=M.PredictionExplanation.objects.create(owner=request.user,evaluation=e,model_name=e.model_name,method='TreeSHAP',explanation=selected,limitations=limitations)
            return Response({'id':x.id,'method':x.method,'explanation':x.explanation,'limitations':x.limitations},status=201)
        flow_qs=M.NetworkFlow.objects.filter(pk=request.data.get('flow_id'))
        if not request.user.is_superuser: flow_qs=flow_qs.filter(Q(job__created_by=request.user)|Q(session__started_by=request.user))
        flow=flow_qs.first()
        if not flow:return err('A valid flow_id or evaluation_id is required.',404)
        evidence={'anomaly_score':flow.anomaly_score,'attack_score':flow.attack_score,'predicted_family':flow.predicted_family,
                  'anomaly_flag':flow.anomaly_flag,'attack_flag':flow.attack_flag,'rule_flag':flow.rule_flag,'features':flow.features}
        limitations='Stored detector evidence is descriptive, not causal proof. Scores are ranking values, not calibrated probabilities.'
        x=M.PredictionExplanation.objects.create(owner=request.user,flow=flow,model_name='stored production pipeline',method='recorded_feature_evidence',explanation=evidence,limitations=limitations)
        return Response({'id':x.id,'method':x.method,'explanation':x.explanation,'limitations':x.limitations},status=201)


class ThreatIntelLookupView(APIView):
    throttle_classes=[ScopedRateThrottle]; throttle_scope='heavy'
    def post(self,request):
        try: kind,indicator=threat_intel_svc.validate_indicator(request.data.get('indicator'))
        except ValueError as exc:return err(str(exc),422)
        provider=str(request.data.get('provider','')).lower()
        if provider not in ('abuseipdb','virustotal','otx'):return err('provider must be abuseipdb, virustotal or otx.')
        cached=M.ThreatIntelRecord.objects.filter(owner=request.user,indicator=indicator,provider=provider,status='confirmed',checked_at__gte=timezone.now()-timedelta(hours=6)).first()
        if cached:return Response({'provider':provider,'indicator':indicator,'indicator_type':kind,'status':cached.status,'data':cached.data,'checked_at':cached.checked_at,'cached':True})
        status_,data=threat_intel_svc.lookup(provider,kind,indicator)
        rec=M.ThreatIntelRecord.objects.create(owner=request.user,indicator_type=kind,indicator=indicator,provider=provider,status=status_,data=data)
        audit(request,'threat_intel_lookup','threat_intel',rec.id,provider=provider,indicator_type=kind)
        return Response({'provider':provider,'indicator':indicator,'indicator_type':kind,'status':status_,'data':data,'checked_at':rec.checked_at,'cached':False})


# ---------------------------------------------------------------- agents
def agent_run_json(a, with_output=True):
    workflow = a.workflow
    d = {"id": a.id, "agent_id": a.agent_id, "agent_name": a.agent_name, "status": a.status, "severity": a.severity,
         "workflow_id": a.workflow_id, "job_id": workflow.job_id if workflow else None,
         "dataset_id": workflow.job.dataset_id if workflow and workflow.job_id else None,
         "evidence_strength": a.evidence_strength, "summary": a.summary, "explanation": a.explanation, "error": a.error, "attempts": a.attempts,
         "started_at": a.started_at, "finished_at": a.finished_at, "duration_ms": a.duration_ms, "input_summary": a.input_summary,
         "findings": [{"id": f.finding_id, "title": f.title, "detail": f.detail, "severity": f.severity, "evidence": f.evidence} for f in a.findings.all()]}
    if with_output:
        d["output"] = a.output
    return d


def workflow_json(w, full=True):
    d = {"id": w.id, "execution_id": w.execution_id, "trigger": w.trigger, "status": w.status, "scope": w.scope, "started_at": w.started_at,
         "finished_at": w.finished_at, "duration_ms": w.duration_ms, "job_id": w.job_id,
         "dataset_id": w.job.dataset_id if w.job_id and w.job else None, "session_id": w.session_id}
    d["agents"] = [agent_run_json(a, full) for a in w.agent_runs.prefetch_related("findings")]
    return d


class AgentsView(APIView):
    def get(self, request):
        runs = M.AgentRun.objects.select_related("workflow", "workflow__job")
        if request.query_params.get("dataset"):
            runs = runs.filter(workflow__job__dataset_id=request.query_params["dataset"])
        if request.query_params.get("job"):
            runs = runs.filter(workflow__job_id=request.query_params["job"])
        out = []
        for c in agent_catalog():
            scoped = runs.filter(agent_id=c["id"])
            last = scoped.order_by("-id").first()
            out.append({**c, "last_run": agent_run_json(last, True) if last else None,
                        "runs_total": scoped.count(), "runs_failed": scoped.filter(status="failed").count()})
        workflow_ids = runs.values("workflow_id")
        lw = M.WorkflowRun.objects.filter(pk__in=workflow_ids).order_by("-id").first()
        return Response({"agents": out, "latest_workflow": workflow_json(lw, full=False) if lw else None,
                         "note": "Six distinct software agents run by an orchestrator; they are not six LLMs. Only the Investigation agent may call Gemini (if configured).",
                         "gemini": get_llm().status(), "threat_intel": get_ti_service().status()})


def frames_from_flows(qs):
    rows = []
    for f in qs:
        r = {**f.features, "dst_port": f.destination_port, "src_ip": f.source_ip, "dst_ip": f.destination_ip, "src_port": f.source_port,
             "protocol": f.protocol, "start_ts": f.flow_start.timestamp() if f.flow_start else None, "label": f.ground_truth_label or None,
             "anomaly_flag": f.anomaly_flag, "attack_flag": f.attack_flag, "attack_score": f.attack_score, "anomaly_score": f.anomaly_score,
             "predicted_family": f.predicted_family or "Benign"}
        rows.append(r)
    return pd.DataFrame(rows)


_RUN_LOCK = __import__("threading").Lock()
_RUNNING_SCOPES = set()          # scope keys with a manual workflow in progress (blocks duplicate concurrent runs)


class RunAgentsView(APIView):
    """Actually invokes the orchestrator over stored flagged flows (optionally for one alert / job / session).

    With no explicit scope the run is limited to the most recent processing job / monitoring session that has flagged
    flows. (Earlier versions mixed every flagged flow of every dataset and mode into one frame, which made the run
    heavy and non-deterministic.) Unexpected failures are logged with a traceback and an error id and returned as a
    structured error instead of a bare HTTP 500.
    """
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "heavy"

    @staticmethod
    def _flagged(qs):
        return qs.filter(Q(attack_flag=True) | Q(anomaly_flag=True) | Q(rule_flag=True))

    def post(self, request):
        d = request.data if isinstance(request.data, dict) else {}
        try:
            max_clusters = max(1, min(int(d.get("max_clusters", 10)), 50))
            job_id = int(d["job_id"]) if d.get("job_id") not in (None, "") else None
            session_id = int(d["session_id"]) if d.get("session_id") not in (None, "") else None
            alert_id = int(d["alert_id"]) if d.get("alert_id") not in (None, "") else None
        except (TypeError, ValueError):
            return err("job_id, session_id, alert_id and max_clusters must be integers.", 400)
        qs = self._flagged(M.NetworkFlow.objects.all())
        if alert_id is not None:
            alert = M.ThreatAlert.objects.filter(pk=alert_id).first()
            if not alert:
                return err("Alert not found.", 404)
            if job_id is not None:
                if not alert.observed_jobs.filter(pk=job_id).exists() and alert.job_id != job_id:
                    return err("Alert was not observed by the selected processing job.", 404)
                qs = self._flagged(M.NetworkFlow.objects.filter(job_id=job_id))
            else:
                qs = self._flagged(M.NetworkFlow.objects.filter(Q(job_id=alert.job_id) if alert.job_id else Q(session_id=alert.session_id)))
            if alert.source_ip:
                qs = qs.filter(source_ip=alert.source_ip)
        elif job_id is not None:
            if not M.ProcessingJob.objects.filter(pk=job_id).exists():
                return err("Processing job not found.", 404)
            qs = qs.filter(job_id=job_id)
        elif session_id is not None:
            if not M.MonitoringSession.objects.filter(pk=session_id).exists():
                return err("Monitoring session not found.", 404)
            qs = qs.filter(session_id=session_id)
        else:
            newest = qs.order_by("-id").values("job_id", "session_id").first()     # newest flagged flow decides the scope
            if newest:
                if newest["job_id"] is not None:
                    qs = qs.filter(job_id=newest["job_id"])
                elif newest["session_id"] is not None:
                    qs = qs.filter(session_id=newest["session_id"])
        flows = list(qs.order_by("-id")[:5000])
        if not flows:
            return err("No flagged flows are stored yet. Process a dataset or run monitoring first.", 404)
        first = flows[0]
        scope_key = f"job:{first.job_id}" if first.job_id else f"session:{first.session_id}" if first.session_id else f"mode:{first.mode}"
        scope_key += f"|alert:{alert_id}"
        with _RUN_LOCK:
            if scope_key in _RUNNING_SCOPES:
                return err("An agent workflow for this scope is already running. Wait for it to finish.", 409)
            _RUNNING_SCOPES.add(scope_key)
        try:
            return self._execute(request, flows, first, max_clusters, scope_key)
        finally:
            with _RUN_LOCK:
                _RUNNING_SCOPES.discard(scope_key)

    def _execute(self, request, flows, first, max_clusters, scope_key):
        error_id = uuid.uuid4().hex[:10]
        stage = "build_frame"
        try:
            df = frames_from_flows(flows)
            mode = first.mode
            stage = "orchestrate_and_persist"
            r = analyze_frame(df, mode=mode, source_type=mode, trigger="manual", scope_id=str(first.dataset_id or first.session_id or ""),
                              dataset=first.dataset, job=first.job, session=first.session, user=request.user, force=True,
                              history=df if "src_ip" in df and df["src_ip"].notna().any() else None, max_clusters=max_clusters,
                              ml_expected=get_model_service().available)
            stage = "serialise"
            audit(request, "agents_run", "workflow", ",".join(map(str, r["workflow_ids"])), flows=len(flows))
            wfs = [workflow_json(w) for w in M.WorkflowRun.objects.filter(pk__in=r["workflow_ids"]).prefetch_related("agent_runs__findings")]
        except Exception as exc:                          # noqa: BLE001 - logged with full context, returned as structured error
            logging.getLogger("hunter.agents").exception("Run Agent Workflow failed error_id=%s stage=%s scope=%s flows=%s mode=%s",
                                                         error_id, stage, scope_key, len(flows), first.mode)
            return err(f"Agent workflow failed during '{stage}' ({type(exc).__name__}). Nothing was recorded for this failed run. "
                       f"See backend log, error id {error_id}.", 500, details={"error_id": error_id, "stage": stage, "exception": type(exc).__name__})
        return Response({"flows_considered": len(flows), "scope": scope_key, "workflows": wfs, "alerts_created": r["alerts_created"],
                         "alerts_updated": r["alerts_updated"],
                         "note": "Workflows that scored below the alert threshold are recorded without creating an alert."}, status=201)


class ExecutionListView(APIView):
    def get(self, request):
        qs = M.WorkflowRun.objects.all()
        p = request.query_params
        if p.get("trigger"):
            qs = qs.filter(trigger=p["trigger"])
        if p.get("dataset"):
            qs = qs.filter(job__dataset_id=p["dataset"])
        if p.get("job"):
            qs = qs.filter(job_id=p["job"])
        if p.get("session"):
            qs = qs.filter(session_id=p["session"])
        return Response(paginate(request, qs.select_related("job__dataset"), lambda w: workflow_json(w, full=False), default=15, maximum=100))


class ExecutionDetailView(APIView):
    def get(self, request, pk):
        w = M.WorkflowRun.objects.select_related("job").filter(pk=pk).first()
        if not w:
            return err("Not found.", 404)
        if request.query_params.get("job") and str(w.job_id) != request.query_params["job"]:
            return err("Workflow does not belong to the selected processing job.", 404)
        if request.query_params.get("dataset") and (not w.job_id or str(w.job.dataset_id) != request.query_params["dataset"]):
            return err("Workflow does not belong to the selected dataset.", 404)
        return Response(workflow_json(w))


# ---------------------------------------------------------------- alerts / investigations
def alert_json(a, detail=False):
    d = {"id": a.id, "status": a.status, "title": a.title, "category": a.category, "severity": a.severity, "risk_score": round(a.risk_score, 1),
         "source_ip": a.source_ip, "destination_ip": a.destination_ip, "destination_port": a.destination_port, "detection_source": a.detection_source,
         "mode": a.mode, "detected_at": a.detected_at, "first_seen": a.first_seen, "last_seen": a.last_seen, "occurrences": a.occurrences,
         "flow_count": a.flow_count, "workflow_id": a.workflow_id, "dataset_id": a.dataset_id, "job_id": a.job_id,
         "observed_job_ids": list(a.observed_jobs.values_list("id", flat=True)), "session_id": a.session_id,
         "investigation_id": getattr(getattr(a, "investigation", None), "id", None) if hasattr(a, "investigation") else None}
    if detail:
        d["evidence"] = a.evidence
        d["actions"] = [{"actor": x.actor, "action": x.action, "from_status": x.from_status, "to_status": x.to_status, "note": x.note, "created_at": x.created_at} for x in a.actions.all()]
    return d


def filter_alerts(request, qs):
    p = request.query_params
    for k, f in (("status", "status"), ("severity", "severity"), ("category", "category__icontains"), ("mode", "mode"), ("source", "detection_source__icontains")):
        if p.get(k):
            qs = qs.filter(**{f: p[k]})
    if p.get("ip") and re.fullmatch(r"[0-9a-fA-F:.]{3,45}", p["ip"]):
        qs = qs.filter(Q(source_ip=p["ip"]) | Q(destination_ip=p["ip"]))
    if p.get("dataset"):
        qs = qs.filter(dataset_id=p["dataset"])
    if p.get("job"):
        qs = qs.filter(Q(job_id=p["job"]) | Q(observed_jobs__id=p["job"])).distinct()
    if p.get("q"):
        term = p["q"].strip()[:150]
        qs = qs.filter(Q(title__icontains=term) | Q(category__icontains=term) |
                       Q(source_ip__icontains=term) | Q(destination_ip__icontains=term))
    qs = apply_dates(qs, request, "detected_at")
    return qs.order_by("-risk_score", "-id") if p.get("ordering") == "risk" else qs.order_by("-id")


class AlertListView(APIView):
    def get(self, request):
        return Response(paginate(request, filter_alerts(request, M.ThreatAlert.objects.select_related("investigation")), alert_json))


class AlertDetailView(APIView):
    def get(self, request, pk):
        a = filter_alerts(request, M.ThreatAlert.objects.all()).filter(pk=pk).first()
        return Response(alert_json(a, True)) if a else err("Not found.", 404)


class AlertTransitionView(APIView):
    def post(self, request, pk):
        to = str(request.data.get("to", ""))
        note = str(request.data.get("note", ""))[:2000]
        if to in ("resolved", "false_positive") and not note.strip():
            return err("A resolution/false-positive note is required.", 422)
        with transaction.atomic():
            a = filter_alerts(request, M.ThreatAlert.objects.select_for_update()).filter(pk=pk).first()
            if not a:
                return err("Not found.", 404)
            allowed = {"new": {"acknowledged", "investigating", "false_positive"},
                       "acknowledged": {"investigating", "resolved", "false_positive"},
                       "investigating": {"resolved", "false_positive"}, "resolved": set(), "false_positive": set()}
            if to not in allowed.get(a.status, set()):
                return err(f"Invalid transition {a.status} -> {to}.", 409)
            old = a.status
            a.status = to
            a.save(update_fields=["status"])
            M.AlertAction.objects.create(alert=a, actor=request.user.username, action="status_change",
                                         from_status=old, to_status=to, note=note)
            inv = M.Investigation.objects.select_for_update().filter(alert=a).first()
            if inv:
                inv.status = {"investigating": "in_progress", "resolved": "closed", "false_positive": "closed"}.get(to, inv.status)
                inv.save(update_fields=["status"])
            audit(request, "alert_transition", "alert", a.id, **{"from": old, "to": to})
        return Response(alert_json(a, True))


def inv_json(i, detail=True):
    d = {"id": i.id, "alert_id": i.alert_id, "status": i.status, "title": i.title, "summary": i.summary, "risk": i.risk, "llm": i.llm,
         "severity": i.alert.severity, "dataset_id": i.alert.dataset_id, "job_id": i.alert.job_id,
         "created_at": i.created_at, "updated_at": i.updated_at, "assigned_to": i.assigned_to_id}
    if detail:
        d.update({"timeline": i.timeline, "hypotheses": i.hypotheses, "evidence": i.evidence, "recommended_actions": i.recommended_actions,
                  "llm_sections": i.llm_sections, "notes": [{"id": n.id, "author": n.author, "text": n.text, "created_at": n.created_at} for n in i.notes.all()],
                  "workflow_id": i.workflow_id,
                  "observed_workflows": [{"id": w.id, "job_id": w.job_id, "dataset_id": w.job.dataset_id if w.job_id else None,
                                          "started_at": w.started_at, "finished_at": w.finished_at, "status": w.status}
                                         for w in i.observed_workflows.select_related("job").order_by("-id")],
                  "alert": alert_json(i.alert, True)})
    return d


def scope_investigations(qs, request):
    p = request.query_params
    if p.get("dataset"):
        qs = qs.filter(alert__dataset_id=p["dataset"])
    if p.get("job"):
        qs = qs.filter(Q(alert__job_id=p["job"]) | Q(alert__observed_jobs__id=p["job"])).distinct()
    return qs


class InvestigationListView(APIView):
    def get(self, request):
        qs = M.Investigation.objects.select_related("alert")
        p = request.query_params
        if p.get("status"):
            qs = qs.filter(status=p["status"])
        if p.get("severity"):
            qs = qs.filter(alert__severity=p["severity"])
        qs = scope_investigations(qs, request)
        if p.get("q"):
            term = p["q"].strip()[:150]
            qs = qs.filter(Q(title__icontains=term) | Q(summary__icontains=term) |
                           Q(alert__category__icontains=term) | Q(alert__source_ip__icontains=term) |
                           Q(alert__destination_ip__icontains=term))
        return Response(paginate(request, qs, lambda i: inv_json(i, False), default=20))


class InvestigationDetailView(APIView):
    def get(self, request, pk):
        i = scope_investigations(M.Investigation.objects.select_related("alert"), request).filter(pk=pk).first()
        return Response(inv_json(i)) if i else err("Not found.", 404)
    def patch(self, request, pk):
        i = scope_investigations(M.Investigation.objects.select_related("alert"), request).filter(pk=pk).first()
        if not i: return err("Not found.",404)
        if "assigned_to" in request.data:
            uid=request.data.get("assigned_to")
            if uid in (None, ""): i.assigned_to=None
            else:
                from django.contrib.auth import get_user_model
                u=get_user_model().objects.filter(pk=uid,is_active=True).first()
                if not u:return err("Assigned user does not exist or is inactive.",422)
                i.assigned_to=u
        if "status" in request.data:
            st=request.data.get("status")
            if st not in dict(M.Investigation.STATUS):return err("Invalid investigation status.",422)
            i.status=st
        i.save(); audit(request,"investigation_updated","investigation",i.id,assigned_to=i.assigned_to_id,status=i.status)
        return Response(inv_json(i))


class InvestigationNoteView(APIView):
    def post(self, request, pk):
        i = scope_investigations(M.Investigation.objects.all(), request).filter(pk=pk).first()
        text = str(request.data.get("text", "")).strip()
        if not i:
            return err("Not found.", 404)
        if not text or len(text) > 5000:
            return err("Note text is required (max 5000 characters).", 422)
        n = M.AnalystNote.objects.create(investigation=i, author=request.user.username, text=text)
        audit(request, "analyst_note", "investigation", i.id)
        return Response({"id": n.id, "author": n.author, "text": n.text, "created_at": n.created_at}, status=201)


class InvestigationRerunView(APIView):
    """Re-run the agent workflow for the alert (e.g. after configuring Gemini)."""
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "heavy"

    def post(self, request, pk):
        i = scope_investigations(M.Investigation.objects.select_related("alert"), request).filter(pk=pk).first()
        if not i:
            return err("Not found.", 404)
        job_id = request.query_params.get("job")
        if job_id and not i.alert.observed_jobs.filter(pk=job_id).exists():
            return err("Investigation was not observed by the selected processing job.", 404)
        request._full_data = {"alert_id": i.alert_id, **({"job_id": int(job_id)} if job_id else {})}
        return RunAgentsView().post(request)


class InvestigationReportView(APIView):
    def get(self, request, pk):
        i = scope_investigations(M.Investigation.objects.select_related("alert"), request).filter(pk=pk).first()
        if not i:
            return err("Not found.", 404)
        a = i.alert
        inv = {"title": i.title, "summary": i.summary, "evidence": i.evidence, "hypotheses": i.hypotheses, "risk": i.risk,
               "recommended_actions": i.recommended_actions, "llm": i.llm, "llm_sections": i.llm_sections}
        selected_job = request.query_params.get("job")
        selected_workflow = (i.observed_workflows.filter(job_id=selected_job).select_related("job").order_by("-id").first()
                             if selected_job else i.workflow)
        if selected_job and selected_workflow is None:
            return err("Investigation has no workflow for the selected processing job.", 404)
        agents = [agent_run_json(x, False) for x in (selected_workflow.agent_runs.all() if selected_workflow else [])]
        notes = [{"author": n.author, "text": n.text, "created_at": n.created_at.isoformat()} for n in i.notes.all()]
        acts = [{"actor": x.actor, "action": x.action, "from_status": x.from_status, "to_status": x.to_status, "note": x.note, "created_at": x.created_at.isoformat()} for x in a.actions.all()]
        aj = json.loads(json.dumps(alert_json(a), default=str))
        fmt = request.query_params.get("format", "md")
        if fmt == "json":
            return Response({"alert": aj, "investigation": inv, "workflow_id": selected_workflow.id if selected_workflow else None,
                             "agents": agents, "notes": notes, "actions": acts})
        md = render_markdown(aj, inv, agents, notes, acts)
        if fmt == "html":
            return HttpResponse(render_html(md), content_type="text/html")
        r = HttpResponse(md, content_type="text/markdown; charset=utf-8")
        r["Content-Disposition"] = f'attachment; filename="incident_{a.id}.md"'
        return r


class AlertsExportView(APIView):
    def get(self, request):
        qs = filter_alerts(request, M.ThreatAlert.objects.all()).distinct()
        def stream():
            buf = io.StringIO()
            writer = csv.writer(buf)
            writer.writerow(["id", "status", "severity", "risk_score", "category", "source_ip", "destination_ip", "destination_port", "detection_source", "mode", "dataset_id", "job_id", "detected_at", "flow_count"])
            yield buf.getvalue(); buf.seek(0); buf.truncate(0)
            for a in qs.iterator(chunk_size=1000):
                writer.writerow([a.id, a.status, a.severity, round(a.risk_score, 1), a.category, a.source_ip or "", a.destination_ip or "", a.destination_port or "", a.detection_source, a.mode, a.dataset_id or "", a.job_id or "", a.detected_at.isoformat(), a.flow_count])
                yield buf.getvalue(); buf.seek(0); buf.truncate(0)
        r = StreamingHttpResponse(stream(), content_type="text/csv; charset=utf-8")
        r["Content-Disposition"] = 'attachment; filename="alerts.csv"'
        return r


# ---------------------------------------------------------------- monitoring
class MonitoringCapabilitiesView(APIView):
    def get(self, request):
        cap=capabilities()
        return Response({"state": "STOPPED" if cap.get("live_capture_possible") else "NOT CONFIGURED", "capabilities": cap, "interfaces": list_interfaces(), "pcaps": list_pcaps(),
                         "privacy": "Only packet headers and payload LENGTHS are used; payload bytes are never stored. TLS payloads cannot be inspected without authorised decryption.",
                         "authorisation": "Live capture must only be run on networks/interfaces you are authorised to monitor."})


class MonitoringInterfacesView(APIView):
    def get(self, request):
        return Response({"interfaces": list_interfaces()})


class MonitoringStartView(APIView):
    required_role = ROLE_ADMIN
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "heavy"

    def post(self, request):
        d = request.data if isinstance(request.data, dict) else {}
        kind = d.get("kind", "live")
        if kind == "live" and d.get("authorised") is not True:
            return err("Live capture requires explicit confirmation that you are authorised to monitor this network ('authorised': true).", 422)
        bpf = d.get("bpf_filter")
        if bpf and not re.fullmatch(r"[A-Za-z0-9 .:/_()!&|=<>\-\[\]]{1,200}", str(bpf)):
            return err("Invalid capture filter.", 422)
        try:
            s = manager.start(request.user, kind=kind, interface=str(d.get("interface", ""))[:100], bpf_filter=bpf, pcap_name=d.get("pcap_name"),
                              scenario=d.get("scenario", "mixed") if d.get("scenario") in ("mixed", "scan", "flood", "bruteforce") else "mixed",
                              window_seconds=min(max(float(d.get("window_seconds", 2.0)), 0.5), 30.0),
                              idle_timeout=min(max(float(d.get("idle_timeout", 30.0)), 2.0), 300.0), realtime_replay=bool(d.get("realtime_replay", False)))
        except RuntimeError as e:
            return err(str(e), 409)
        except (ValueError, KeyError) as e:
            return err(str(e), 422)
        audit(request, "monitoring_start", "session", s.id, kind=kind, interface=s.interface, authorised=bool(d.get("authorised")))
        return Response(manager.status(), status=202)


class MonitoringStopView(APIView):
    required_role = ROLE_ADMIN

    def post(self, request):
        ok = manager.stop()
        audit(request, "monitoring_stop", "session", manager.session.id if manager.session else "")
        return Response({"stopped": ok, **manager.status()})


class MonitoringStatusView(APIView):
    def get(self, request):
        return Response(manager.status())


def session_json(s):
    return {"id": s.id, "interface": s.interface, "provider": s.provider, "source_type": s.source_type, "status": s.status, "started_at": s.started_at,
            "stopped_at": s.stopped_at, "stats": s.stats, "error": s.error, "error_hint": s.error_hint, "params": s.params}


class MonitoringSessionsView(APIView):
    def get(self, request):
        return Response(paginate(request, M.MonitoringSession.objects.all(), session_json, default=10))


class LiveAlertsView(APIView):
    def get(self, request):
        qs = M.ThreatAlert.objects.exclude(mode="dataset").exclude(mode="cloud").order_by("-id")
        if request.query_params.get("session"):
            qs = qs.filter(session_id=request.query_params["session"])
        return Response(paginate(request, qs, alert_json, default=20))


class IgnoreAcceptNegotiation(BaseContentNegotiation):
    """Browsers open the stream with Accept: text/event-stream, which DRF (JSON-only) would reject with 406."""
    def select_parser(self, request, parsers):
        return parsers[0]

    def select_renderer(self, request, renderers, format_suffix=None):
        return (renderers[0], renderers[0].media_type)


class MonitoringStreamView(APIView):
    content_negotiation_class = IgnoreAcceptNegotiation
    """Server-Sent Events: status, stats, flows, alert events. The browser reads it with fetch() so the auth header is used."""
    def get(self, request):
        q = bus.subscribe()

        def gen():
            try:
                yield bus.format_sse({"type": "status", "data": manager.status()})
                import queue as _q
                while True:
                    try:
                        yield bus.format_sse(q.get(timeout=15))
                    except _q.Empty:
                        yield ": heartbeat\n\n"
            finally:
                bus.unsubscribe(q)

        r = StreamingHttpResponse(gen(), content_type="text/event-stream")
        r["Cache-Control"], r["X-Accel-Buffering"] = "no-cache", "no"
        return r


# ---------------------------------------------------------------- cloud
class CloudProvidersView(APIView):
    def get(self, request):
        local = manager.status()
        return Response({"local": {"id": "local", "label": "Local / on-premises monitoring", "state": "active" if local.get("active") else "available",
                                   "sessions": M.MonitoringSession.objects.count(), "flows": M.NetworkFlow.objects.exclude(mode="dataset").exclude(mode="cloud").count()},
                         "providers": [cloud_svc.provider_state(pid) for pid in PROVIDERS],
                         "note": "A provider shows 'Connected' only after a real connection test succeeded; otherwise 'Not configured' or 'Configured - not tested'. "
                                 "The platform works in local-only mode without any cloud credentials."})


class CloudTestView(APIView):
    required_role = ROLE_ADMIN

    def post(self, request, provider):
        if provider not in PROVIDERS:
            return err("Unknown provider.", 404)
        r = cloud_svc.test_connection(provider)
        audit(request, "cloud_test", "cloud", provider, ok=r.get("ok"))
        return Response({**r, "state": cloud_svc.provider_state(provider)})


class CloudSyncView(APIView):
    required_role = ROLE_ADMIN
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "heavy"

    def post(self, request, provider):
        if provider not in PROVIDERS:
            return err("Unknown provider.", 404)
        r = cloud_svc.sync(provider, request.user)
        audit(request, "cloud_sync", "cloud", provider, ok=r.get("ok"))
        return Response(r, status=200 if r.get("ok") else 400)


class CloudIngestView(APIView):
    """POST {"provider":"aws|azure|gcp","events":[normalised events]} or {"provider":"aws","aws_lines":"<VPC flow log lines>"}."""
    def post(self, request):
        d = request.data if isinstance(request.data, dict) else {}
        pid = d.get("provider")
        if pid not in PROVIDERS:
            return err("provider must be aws, azure or gcp.", 422)
        events = []
        if isinstance(d.get("aws_lines"), str) and pid == "aws":
            for line in d["aws_lines"].splitlines()[:5000]:
                try:
                    ev = PROVIDERS["aws"].normalise(line)
                except ValueError:
                    continue
                if ev:
                    events.append(ev)
        elif isinstance(d.get("events"), list):
            for e in d["events"][:5000]:
                ev = make_event(pid, **{k: e.get(k) for k in ("event_time", "source_ip", "destination_ip", "source_port", "destination_port", "protocol", "packets", "bytes", "action", "duration_seconds")}) if isinstance(e, dict) else None
                if ev:
                    events.append(ev)
        if not events:
            return err("No valid events supplied.", 422)
        r = cloud_svc.import_events(pid, events, mode="api_ingest", analyse=bool(d.get("analyse", True)), user=request.user)
        audit(request, "cloud_ingest", "cloud", pid, events=len(events))
        return Response(r, status=201)


class CloudEventsView(APIView):
    def get(self, request):
        qs = M.CloudEvent.objects.all()
        if request.query_params.get("provider"):
            qs = qs.filter(provider=request.query_params["provider"])
        return Response(paginate(request, qs, lambda e: {"id": e.id, "provider": e.provider, "event_time": e.event_time, "source_ip": e.source_ip, "destination_ip": e.destination_ip,
                                                          "destination_port": e.destination_port, "protocol": e.protocol, "packets": e.packets, "bytes": e.bytes,
                                                          "action": e.action, "analysed": e.analysed, "collection_mode": e.collection_mode}))


class CloudLogsView(APIView):
    def get(self, request):
        qs = M.CloudLog.objects.all()
        if request.query_params.get("provider"):
            qs = qs.filter(provider=request.query_params["provider"])
        return Response(paginate(request, qs, lambda l: {"provider": l.provider, "level": l.level, "message": l.message, "created_at": l.created_at}))


# ---------------------------------------------------------------- overview / settings / audit
class OverviewView(APIView):
    def get(self, request):
        fl = M.NetworkFlow.objects
        total = fl.count()
        susp = fl.filter(Q(attack_flag=True) | Q(anomaly_flag=True) | Q(rule_flag=True)).count()
        al = M.ThreatAlert.objects
        metrics = None
        p = Path(settings.ML_ARTIFACTS_DIR) / "model_metrics.json"
        if p.is_file():
            try:
                metrics = json.loads(p.read_text(encoding="utf-8"))
            except ValueError:
                pass
        sev = {s: al.filter(severity=s).count() for s in ("Low", "Medium", "High", "Critical")}
        by_mode = {r["mode"]: r["n"] for r in fl.order_by().values("mode").annotate(n=Count("id"))}
        attack_categories = {r["category"]: r["n"] for r in al.order_by().values("category").annotate(n=Count("id"))}
        predicted_families = {r["predicted_family"]: r["n"] for r in fl.exclude(predicted_family="").order_by().values("predicted_family").annotate(n=Count("id"))}
        agent_runs_total = M.AgentRun.objects.count()
        agent_runs_failed = M.AgentRun.objects.filter(status="failed").count()
        finding_severity = {level: 0 for level in ("Low", "Medium", "High", "Critical")}
        for output in M.AgentRun.objects.filter(agent_id="risk_assessment").values_list("output", flat=True).iterator(chunk_size=500):
            level = (output or {}).get("severity")
            if level in finding_severity:
                finding_severity[level] += 1
        agent_stats = {r["agent_id"]: {"runs": r["runs"], "failed": r["failed"]} for r in
                       M.AgentRun.objects.order_by().values("agent_id").annotate(runs=Count("id"), failed=Count("id", filter=Q(status="failed")))}
        latest_job = M.ProcessingJob.objects.filter(status="completed").select_related("dataset").first()
        latest_dataset_job = job_json(latest_job) if latest_job else None
        return Response({"total_flows": total, "stored_flows": total, "flows_by_mode": by_mode, "suspicious_flows": susp, "benign_flows": total - susp,
                         "total_alerts": al.count(), "open_alerts": al.exclude(status="resolved").count(), "alerts_by_severity": sev,
                         "high_risk_incidents": sev["High"] + sev["Critical"], "alerts_by_status": {s: al.filter(status=s).count() for s in ("new", "acknowledged", "investigating", "resolved")},
                         "attack_category_distribution": attack_categories, "predicted_family_distribution": predicted_families,
                         "findings_by_severity": finding_severity,
                         "agent_execution_stats": {"total": agent_runs_total, "failed": agent_runs_failed, "succeeded": agent_runs_total - agent_runs_failed, "by_agent": agent_stats},
                         "active_investigations": M.Investigation.objects.exclude(status="closed").count(),
                         "monitoring": manager.status(), "latest_investigations": [inv_json(i, False) for i in M.Investigation.objects.select_related("alert")[:5]],
                         "model_metrics": metrics, "datasets": M.Dataset.objects.count(), "jobs_running": M.ProcessingJob.objects.filter(status="running").count(),
                         "latest_dataset_job": latest_dataset_job,
                         "note": "Flow totals count stored NetworkFlow records. New dataset jobs store every scored row; older jobs may contain only their historical flagged/sample records. Latest job summary reports source rows, valid rows, invalid rows and stored rows separately."})


class SettingsView(APIView):
    def get(self, request):
        from agents.risk_agent import load_config
        ti = get_ti_service().status()
        return Response({"role": role_of(request.user), "gemini": get_llm().status(), "threat_intel": ti,
                         "cloud": [cloud_svc.provider_state(p) for p in PROVIDERS], "capture": capabilities(), "model_service": get_model_service().status(),
                         "risk_scoring": load_config(), "limits": {"max_upload_mb": settings.MAX_UPLOAD_MB, "max_job_incidents": settings.MAX_JOB_INCIDENTS},
                         "database": settings.DATABASES["default"]["ENGINE"].split(".")[-1], "debug": settings.DEBUG,
                         "enforcement": "No automatic blocking/isolation exists. Response actions are proposals that require analyst approval."})


class AuditLogView(APIView):
    required_role = ROLE_ADMIN

    def get(self, request):
        return Response(paginate(request, M.AuditLog.objects.all(), lambda a: {"id": a.id, "created_at": a.created_at, "actor": a.actor, "action": a.action,
                                                                                "target_type": a.target_type, "target_id": a.target_id, "details": a.details}, default=50))


# ---------------------------------------------------------------- Gemini assistant (supplementary; never acts on the system)
from .services.gemini_context import MODULES as GEMINI_MODULES, MODULE_LABELS as GEMINI_MODULE_LABELS, build_context as gemini_build_context

GEMINI_MAX_MESSAGE_CHARS = 4000
GEMINI_MAX_MESSAGES_PER_CONVERSATION = 200
GEMINI_MAX_CONVERSATIONS_PER_USER = 200


def _gemini_message_json(m):
    return {"id": m.id, "role": m.role, "content": m.content, "status": m.status, "error_code": m.error_code, "model": m.model_name,
            "module": m.module, "context_used": m.context_used, "notes": m.notes, "created_at": m.created_at}


def _gemini_conversation_json(c, with_messages=False):
    d = {"id": c.id, "title": c.title, "module": c.module, "created_at": c.created_at, "updated_at": c.updated_at}
    if with_messages:
        d["messages"] = [_gemini_message_json(m) for m in c.messages.all()]
    else:
        d["message_count"] = c.messages.count()
    return d


def _gemini_owned(request, pk):
    return M.ChatConversation.objects.filter(pk=pk, owner=request.user).first()       # another user's id behaves like "not found"


def _gemini_validate_text(value):
    if not isinstance(value, str):
        return None, "content must be a string."
    text = value.strip()
    if not text:
        return None, "Message must not be empty."
    if len(text) > GEMINI_MAX_MESSAGE_CHARS:
        return None, f"Message is too long (max {GEMINI_MAX_MESSAGE_CHARS} characters)."
    return text, None


def _gemini_scope(d):
    module = d.get("module") or "general"
    if module not in GEMINI_MODULES:
        return None, None, f"module must be one of: {', '.join(GEMINI_MODULES)}."
    params = d.get("params") or {}
    if not isinstance(params, dict):
        return None, None, "params must be an object."
    clean = {}
    for k in ("job_id", "session_id", "alert_id", "investigation_id", "workflow_id", "dataset_id"):
        if params.get(k) not in (None, ""):
            try:
                clean[k] = int(params[k])
            except (TypeError, ValueError):
                return None, None, f"params.{k} must be an integer."
    return module, clean, None


def _gemini_answer(request, history, text, module, params):
    """Build real application context, call Gemini through the existing GeminiExplainer, return (reply dict, context sections)."""
    app_data, sections, problems = gemini_build_context(module, params)
    reply = get_llm().chat(history, text, app_data=app_data, user_key=request.user.pk)
    if problems:
        reply = {**reply, "notes": [*reply.get("notes", []), *problems]}
    return reply, sections


class GeminiBase(APIView):
    """Chat data is private to the user; viewers may chat (read_only_post) because nothing but their own conversations is written."""
    read_only_post = True
    throttle_classes = [ScopedRateThrottle]
    throttle_scope = "gemini"


class GeminiStatusView(GeminiBase):
    def get(self, request):
        st = get_llm().status()
        try:
            import google.genai  # noqa: F401
            sdk = True
        except ImportError:
            sdk = False
        msg = None
        if not st["configured"]:
            msg = "Gemini is not configured. Add GEMINI_API_KEY (and optionally GEMINI_MODEL) to the backend .env file and restart the backend."
        elif not sdk:
            msg = "The google-genai package is not installed. Run: pip install google-genai"
        return Response({"configured": st["configured"], "model": st["model"], "sdk_installed": sdk, "ready": st["configured"] and sdk, "message": msg,
                         "modules": [{"id": m, "label": GEMINI_MODULE_LABELS[m]} for m in GEMINI_MODULES],
                         "limits": {"max_message_chars": GEMINI_MAX_MESSAGE_CHARS, "per_user_calls_per_minute": get_llm().cfg.chat_max_calls_per_minute},
                         "safety": "Gemini is a supplementary explainer. It cannot block IPs, isolate devices or run remediation, and it does not change detection results."})


class GeminiConversationListView(GeminiBase):
    def get(self, request):
        qs = M.ChatConversation.objects.filter(owner=request.user)
        return Response({"conversations": [_gemini_conversation_json(c) for c in qs[:GEMINI_MAX_CONVERSATIONS_PER_USER]]})

    def post(self, request):
        d = request.data if isinstance(request.data, dict) else {}
        title = d.get("title")
        if title is not None:
            if not isinstance(title, str) or not title.strip() or len(title.strip()) > 120:
                return err("title must be 1-120 characters.", 400)
            title = title.strip()
        module = d.get("module") or ""
        if module and module not in GEMINI_MODULES:
            return err("Unknown module.", 400)
        if M.ChatConversation.objects.filter(owner=request.user).count() >= GEMINI_MAX_CONVERSATIONS_PER_USER:
            return err("Conversation limit reached. Delete old conversations first.", 409)
        c = M.ChatConversation.objects.create(owner=request.user, title=title or "New conversation", module=module)
        return Response(_gemini_conversation_json(c, True), status=201)


class GeminiConversationDetailView(GeminiBase):
    def get(self, request, pk):
        c = _gemini_owned(request, pk)
        return Response(_gemini_conversation_json(c, True)) if c else err("Conversation not found.", 404)

    def patch(self, request, pk):
        c = _gemini_owned(request, pk)
        if not c:
            return err("Conversation not found.", 404)
        d = request.data if isinstance(request.data, dict) else {}
        title = d.get("title")
        if not isinstance(title, str) or not title.strip() or len(title.strip()) > 120:
            return err("title must be 1-120 characters.", 400)
        c.title = title.strip()
        c.save(update_fields=["title", "updated_at"])
        return Response(_gemini_conversation_json(c))

    def delete(self, request, pk):
        c = _gemini_owned(request, pk)
        if not c:
            return err("Conversation not found.", 404)
        c.delete()
        audit(request, "gemini_conversation_deleted", "conversation", pk)
        return Response({"deleted": True, "id": pk})


class GeminiMessageView(GeminiBase):
    """Stores the user's message, calls Gemini with real application context, stores the answer (or the failure, so Retry works)."""

    def post(self, request, pk):
        c = _gemini_owned(request, pk)
        if not c:
            return err("Conversation not found.", 404)
        d = request.data if isinstance(request.data, dict) else {}
        text, problem = _gemini_validate_text(d.get("content"))
        if problem:
            return err(problem, 400)
        module, params, problem = _gemini_scope(d)
        if problem:
            return err(problem, 400)
        if c.messages.count() >= GEMINI_MAX_MESSAGES_PER_CONVERSATION:
            return err("This conversation is full. Start a new conversation.", 409)
        history = [{"role": m.role, "content": m.content} for m in c.messages.filter(status="ok")]
        user_msg = M.ChatMessage.objects.create(conversation=c, role="user", content=redact_for_storage(text), module=module)
        if c.title == "New conversation" and not history:
            c.title = text.replace("\n", " ")[:60]
            c.save(update_fields=["title", "updated_at"])
        return self._respond(request, c, user_msg, history, text, module, params)

    @staticmethod
    def _respond(request, c, user_msg, history, text, module, params):
        reply, sections = _gemini_answer(request, history, text, module, params)
        if reply["ok"]:
            a = M.ChatMessage.objects.create(conversation=c, role="assistant", content=reply["text"], model_name=reply.get("model", ""), module=module,
                                             context_used=sections, notes=reply.get("notes", []))
        else:
            a = M.ChatMessage.objects.create(conversation=c, role="assistant", content=reply["message"], status="error", error_code=reply["error_code"], module=module)
        c.save(update_fields=["updated_at"])
        audit(request, "gemini_chat", "conversation", c.pk, ok=reply["ok"], error_code=reply.get("error_code", ""), module=module)
        return Response({"ok": reply["ok"], "user_message": _gemini_message_json(user_msg), "assistant_message": _gemini_message_json(a),
                         "conversation": _gemini_conversation_json(c)}, status=201)


class GeminiRetryView(GeminiBase):
    """Regenerate after a failed answer: replaces the trailing error message using the same user question."""

    def post(self, request, pk):
        c = _gemini_owned(request, pk)
        if not c:
            return err("Conversation not found.", 404)
        last = c.messages.last()
        if not last or last.role != "assistant" or last.status != "error":
            return err("Nothing to retry: the last message is not a failed answer.", 409)
        user_msg = c.messages.filter(role="user", id__lt=last.id).last()
        if not user_msg:
            return err("Nothing to retry.", 409)
        d = request.data if isinstance(request.data, dict) else {}
        module, params, problem = _gemini_scope({"module": d.get("module") or user_msg.module or "general", "params": d.get("params")})
        if problem:
            return err(problem, 400)
        last.delete()
        history = [{"role": m.role, "content": m.content} for m in c.messages.filter(status="ok").filter(id__lt=user_msg.id)]
        return GeminiMessageView._respond(request, c, user_msg, history, user_msg.content, module, params)


class GeminiAssistView(GeminiBase):
    """Contextual, stateless assistance for one dashboard module. Nothing is stored; the answer is grounded in live application data."""

    def post(self, request):
        d = request.data if isinstance(request.data, dict) else {}
        text, problem = _gemini_validate_text(d.get("question"))
        if problem:
            return err(problem.replace("content", "question"), 400)
        module, params, problem = _gemini_scope(d)
        if problem:
            return err(problem, 400)
        reply, sections = _gemini_answer(request, [], text, module, params)
        audit(request, "gemini_assist", "module", module, ok=reply["ok"], error_code=reply.get("error_code", ""))
        if not reply["ok"]:
            return Response({"ok": False, "module": module, "error_code": reply["error_code"], "error": reply["message"], "context_used": sections}, status=200)
        return Response({"ok": True, "module": module, "answer": reply["text"], "notes": reply.get("notes", []), "model": reply.get("model"), "context_used": sections})


def redact_for_storage(text):
    """Credentials a user pastes by mistake are not persisted."""
    from agents.gemini_client import redact_secrets
    return redact_secrets(text)
