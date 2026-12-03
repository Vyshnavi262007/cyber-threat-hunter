from django.db import models


class Flow(models.Model):
    """One scored network flow (every flow submitted to the API is stored)."""
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    destination_port = models.PositiveIntegerField(db_index=True)
    features = models.JSONField()                      # the 21 behavioral features used for scoring
    anomaly_score = models.FloatField()                # Isolation Forest (Step 3)
    anomaly_label = models.CharField(max_length=10)    # Normal / Anomaly
    deviation_score = models.FloatField()              # adaptive baseline (Step 4)
    risk_score = models.FloatField(db_index=True)      # contextual risk (Step 5)
    risk_level = models.CharField(max_length=6, db_index=True)   # Low / Medium / High

    class Meta:
        ordering = ["-id"]


class Alert(models.Model):
    """
    Medium/High alert, stored exactly as generated AT DETECTION TIME.
    Alerts are immutable: the explanation is never recomputed from a later baseline.
    """
    flow = models.OneToOneField(Flow, on_delete=models.CASCADE, related_name="alert")
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    risk_score = models.FloatField(db_index=True)
    risk_level = models.CharField(max_length=6, db_index=True)
    drivers = models.JSONField(default=list)           # which signals contributed
    anomaly = models.JSONField()                       # score, evidence, driving features
    baseline_deviation = models.JSONField()            # score, evidence, deviating features
    context = models.JSONField()                       # port, service, type, factor
    explanation = models.TextField()
    recommended_action = models.CharField(max_length=40)
    recommended_response = models.TextField()          # advisory text only
    automated_action = models.CharField(max_length=10, default="none")
    note = models.TextField()

    class Meta:
        ordering = ["-id"]

    def save(self, *args, **kwargs):
        if not self._state.adding:
            raise ValueError("Alerts are immutable: they keep the evidence generated at detection time.")
        super().save(*args, **kwargs)


class AlertAnalysis(models.Model):
    """
    Cached LLM analysis of an alert. Separate from Alert on purpose: the alert (the ML prediction and
    its detection-time evidence) stays immutable, and an analysis can never overwrite it.
    Only successful LLM replies are stored; rule-based fallbacks and failures are not.
    """
    alert = models.ForeignKey(Alert, on_delete=models.CASCADE, related_name="analyses")
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    provider = models.CharField(max_length=30)
    model = models.CharField(max_length=100)
    prompt_version = models.CharField(max_length=10)
    input_hash = models.CharField(max_length=64, db_index=True)   # same input + model + prompt => reuse
    analysis = models.JSONField()

    class Meta:
        ordering = ["-id"]
        constraints = [models.UniqueConstraint(fields=["alert", "input_hash"], name="unique_analysis_per_input")]


class AlertInvestigation(models.Model):
    """The HUMAN analyst's status and note for an alert. Never written by the model or the LLM."""
    STATUS_CHOICES = [("new", "New"), ("in_review", "In review"), ("confirmed_threat", "Confirmed threat"),
                      ("false_positive", "False positive"), ("closed", "Closed")]
    alert = models.OneToOneField(Alert, on_delete=models.CASCADE, related_name="investigation")
    status = models.CharField(max_length=20, choices=STATUS_CHOICES, default="new")
    analyst_note = models.TextField(blank=True, default="")
    updated_at = models.DateTimeField(auto_now=True)



class InvestigationRun(models.Model):
    """Persisted deterministic investigation output; does not alter immutable detection evidence."""
    alert = models.ForeignKey(Alert, on_delete=models.CASCADE, related_name="investigation_runs")
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    playbook_version = models.CharField(max_length=20, default="1.0")
    result = models.JSONField()

    class Meta:
        ordering = ["-id"]


class InvestigationAuditEvent(models.Model):
    """Append-only audit trail for investigation automation and human verdict updates."""
    alert = models.ForeignKey(Alert, on_delete=models.CASCADE, related_name="audit_events")
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    event_type = models.CharField(max_length=40)
    actor_type = models.CharField(max_length=20, default="system")
    details = models.JSONField(default=dict)

    class Meta:
        ordering = ["-id"]


class CloudFlowRecord(models.Model):
    """Normalized cloud/on-prem flow metadata. Raw provider records are never treated as CICIDS features."""
    SOURCE_CHOICES = [("aws_vpc_flow_logs", "AWS VPC Flow Logs"), ("on_prem", "On-premises")]
    source = models.CharField(max_length=32, choices=SOURCE_CHOICES, db_index=True)
    collected_at = models.DateTimeField(auto_now_add=True, db_index=True)
    source_ip = models.GenericIPAddressField()
    destination_ip = models.GenericIPAddressField()
    source_port = models.PositiveIntegerField()
    destination_port = models.PositiveIntegerField(db_index=True)
    protocol = models.PositiveIntegerField()
    packets = models.PositiveBigIntegerField()
    bytes = models.PositiveBigIntegerField()
    action = models.CharField(max_length=10)
    duration_seconds = models.PositiveBigIntegerField()
    collection_mode = models.CharField(max_length=32, default="fixture_or_export")
    raw_metadata = models.JSONField(default=dict)


class AgentExecution(models.Model):
    """Persisted deterministic agent execution; agents provide evidence, never automatic containment."""
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    status = models.CharField(max_length=16, default="completed")
    trigger = models.CharField(max_length=40, default="manual_dashboard_run")
    result = models.JSONField(default=dict)
