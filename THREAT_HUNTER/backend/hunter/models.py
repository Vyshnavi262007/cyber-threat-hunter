"""Persistent entities for the platform. Portable SQL only (SQLite for local use, PostgreSQL compatible)."""
from django.conf import settings
from django.db import models
from django.db.models import Q


class Dataset(models.Model):
    STATUS = [("uploaded", "Uploaded"), ("valid", "Valid"), ("invalid", "Invalid"), ("processing", "Processing"),
              ("processed", "Processed"), ("failed", "Failed")]
    name = models.CharField(max_length=255)
    original_filename = models.CharField(max_length=255)
    stored_path = models.CharField(max_length=1000)
    origin = models.CharField(max_length=20, default="upload")          # upload | server_file | sample
    size_bytes = models.PositiveBigIntegerField(default=0)
    row_count = models.PositiveBigIntegerField(null=True, blank=True)
    columns = models.JSONField(default=list)
    has_label = models.BooleanField(default=False)
    has_ip = models.BooleanField(default=False)
    status = models.CharField(max_length=12, choices=STATUS, default="uploaded", db_index=True)
    validation = models.JSONField(default=dict)
    uploaded_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-id"]


class ProcessingJob(models.Model):
    STATUS = [("queued", "Queued"), ("running", "Running"), ("completed", "Completed"), ("failed", "Failed"),
              ("cancelled", "Cancelled")]
    dataset = models.ForeignKey(Dataset, on_delete=models.CASCADE, related_name="jobs")
    status = models.CharField(max_length=10, choices=STATUS, default="queued", db_index=True)
    stage = models.CharField(max_length=40, default="queued")
    progress = models.FloatField(default=0.0)
    rows_total = models.PositiveBigIntegerField(default=0)
    rows_processed = models.PositiveBigIntegerField(default=0)
    params = models.JSONField(default=dict)
    summary = models.JSONField(default=dict)
    error = models.TextField(blank=True, default="")
    cancel_requested = models.BooleanField(default=False)
    created_at = models.DateTimeField(auto_now_add=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)

    class Meta:
        ordering = ["-id"]


class MonitoringSession(models.Model):
    STATUS = [("starting", "Starting"), ("running", "Running"), ("stopped", "Stopped"), ("finished", "Finished"),
              ("failed", "Failed"), ("recovering", "Recovering")]
    SOURCE = [("live", "Live capture"), ("pcap_replay", "PCAP replay"), ("synthetic_test", "Synthetic test traffic")]
    interface = models.CharField(max_length=200, blank=True, default="")
    provider = models.CharField(max_length=30)
    source_type = models.CharField(max_length=20, choices=SOURCE, db_index=True)
    status = models.CharField(max_length=12, choices=STATUS, default="starting", db_index=True)
    started_at = models.DateTimeField(auto_now_add=True, db_index=True)
    stopped_at = models.DateTimeField(null=True, blank=True)
    started_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)
    params = models.JSONField(default=dict)
    stats = models.JSONField(default=dict)
    error = models.TextField(blank=True, default="")
    error_hint = models.TextField(blank=True, default="")

    class Meta:
        ordering = ["-id"]


class NetworkFlow(models.Model):
    MODES = [("dataset", "Dataset"), ("live", "Live"), ("pcap_replay", "PCAP replay"),
             ("synthetic_test", "Synthetic test"), ("cloud", "Cloud")]
    mode = models.CharField(max_length=14, choices=MODES, db_index=True)
    dataset = models.ForeignKey(Dataset, null=True, blank=True, on_delete=models.CASCADE, related_name="flows")
    job = models.ForeignKey(ProcessingJob, null=True, blank=True, on_delete=models.CASCADE, related_name="flows")
    session = models.ForeignKey(MonitoringSession, null=True, blank=True, on_delete=models.CASCADE, related_name="flows")
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    flow_start = models.DateTimeField(null=True, blank=True, db_index=True)
    source_ip = models.GenericIPAddressField(null=True, blank=True, db_index=True)
    destination_ip = models.GenericIPAddressField(null=True, blank=True, db_index=True)
    source_port = models.PositiveIntegerField(null=True, blank=True)
    destination_port = models.PositiveIntegerField(db_index=True)
    protocol = models.PositiveSmallIntegerField(null=True, blank=True)
    features = models.JSONField(default=dict)
    anomaly_score = models.FloatField(null=True, blank=True)
    anomaly_flag = models.BooleanField(default=False)
    attack_score = models.FloatField(null=True, blank=True)
    attack_flag = models.BooleanField(default=False)
    rule_flag = models.BooleanField(default=False)                         # matched an explicit behavioural rule (port scan, flood, ...)
    predicted_family = models.CharField(max_length=30, blank=True, default="", db_index=True)
    ground_truth_label = models.CharField(max_length=60, blank=True, default="")   # evaluation only, never a model input

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["mode", "-created_at"]), models.Index(fields=["job", "attack_flag"]),
                   models.Index(fields=["session", "-id"]), models.Index(fields=["source_ip", "destination_ip"])]


class WorkflowRun(models.Model):
    """One orchestrator execution (the six agents for one incident cluster, or a manual 'Run agent workflow')."""
    execution_id = models.CharField(max_length=40, unique=True)
    trigger = models.CharField(max_length=30, default="manual")        # manual | dataset_job | live_monitor | cloud_sync
    status = models.CharField(max_length=12, default="completed", db_index=True)
    scope = models.JSONField(default=dict)
    started_at = models.DateTimeField(db_index=True)
    finished_at = models.DateTimeField(null=True, blank=True)
    duration_ms = models.FloatField(default=0.0)
    job = models.ForeignKey(ProcessingJob, null=True, blank=True, on_delete=models.SET_NULL, related_name="workflows")
    session = models.ForeignKey(MonitoringSession, null=True, blank=True, on_delete=models.SET_NULL, related_name="workflows")
    created_by = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, on_delete=models.SET_NULL)

    class Meta:
        ordering = ["-id"]


class AgentRun(models.Model):
    """Input/output record of ONE agent inside a workflow run."""
    workflow = models.ForeignKey(WorkflowRun, on_delete=models.CASCADE, related_name="agent_runs")
    agent_id = models.CharField(max_length=40, db_index=True)
    agent_name = models.CharField(max_length=80)
    status = models.CharField(max_length=30)
    severity = models.CharField(max_length=10, default="info")
    evidence_strength = models.FloatField(default=0.0)
    summary = models.TextField(blank=True, default="")
    explanation = models.TextField(blank=True, default="")
    input_summary = models.JSONField(default=dict)
    output = models.JSONField(default=dict)
    error = models.TextField(blank=True, default="")
    attempts = models.PositiveSmallIntegerField(default=1)
    started_at = models.DateTimeField(null=True)
    finished_at = models.DateTimeField(null=True)
    duration_ms = models.FloatField(default=0.0)

    class Meta:
        ordering = ["id"]
        constraints = [models.UniqueConstraint(fields=["workflow", "agent_id"], name="one_record_per_agent_per_run")]


class AgentFinding(models.Model):
    agent_run = models.ForeignKey(AgentRun, on_delete=models.CASCADE, related_name="findings")
    finding_id = models.CharField(max_length=120)
    title = models.CharField(max_length=300)
    detail = models.TextField(blank=True, default="")
    severity = models.CharField(max_length=10, default="info")
    evidence = models.JSONField(default=dict)

    class Meta:
        ordering = ["id"]


class ThreatAlert(models.Model):
    STATUS = [("new", "New"), ("acknowledged", "Acknowledged"), ("investigating", "Investigating"), ("resolved", "Resolved"), ("false_positive", "False Positive")]
    ORDER = {"new": 0, "acknowledged": 1, "investigating": 2, "resolved": 3, "false_positive": 3}
    fingerprint = models.CharField(max_length=64, db_index=True)
    status = models.CharField(max_length=14, choices=STATUS, default="new", db_index=True)
    title = models.CharField(max_length=300)
    category = models.CharField(max_length=80, db_index=True)
    severity = models.CharField(max_length=10, db_index=True)                 # Low | Medium | High | Critical
    risk_score = models.FloatField(db_index=True)
    source_ip = models.GenericIPAddressField(null=True, blank=True, db_index=True)
    destination_ip = models.GenericIPAddressField(null=True, blank=True, db_index=True)
    destination_port = models.PositiveIntegerField(null=True, blank=True)
    detection_source = models.CharField(max_length=40)                        # e.g. "dataset:ml+rules", "live:ml+rules", "cloud:rules"
    mode = models.CharField(max_length=14, db_index=True)
    detected_at = models.DateTimeField(db_index=True)
    first_seen = models.DateTimeField()
    last_seen = models.DateTimeField()
    occurrences = models.PositiveIntegerField(default=1)
    flow_count = models.PositiveIntegerField(default=0)
    evidence = models.JSONField(default=dict)
    dataset = models.ForeignKey(Dataset, null=True, blank=True, on_delete=models.SET_NULL)
    job = models.ForeignKey(ProcessingJob, null=True, blank=True, on_delete=models.SET_NULL, related_name="alerts")
    # A deduplicated alert can be observed by multiple processing jobs. Keep the
    # primary/latest job FK for compatibility and retain every historical observer.
    observed_jobs = models.ManyToManyField(ProcessingJob, blank=True, related_name="observed_alerts")
    session = models.ForeignKey(MonitoringSession, null=True, blank=True, on_delete=models.SET_NULL, related_name="alerts")
    workflow = models.ForeignKey(WorkflowRun, null=True, blank=True, on_delete=models.SET_NULL, related_name="alerts")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-id"]
        constraints = [models.UniqueConstraint(fields=["fingerprint"], condition=~Q(status__in=["resolved", "false_positive"]),
                                               name="one_unresolved_alert_per_fingerprint")]
        indexes = [models.Index(fields=["status", "-risk_score"]), models.Index(fields=["mode", "-detected_at"])]


class AlertAction(models.Model):
    """Append-only analyst/system actions on an alert."""
    alert = models.ForeignKey(ThreatAlert, on_delete=models.CASCADE, related_name="actions")
    actor = models.CharField(max_length=150)
    action = models.CharField(max_length=40)
    from_status = models.CharField(max_length=14, blank=True, default="")
    to_status = models.CharField(max_length=14, blank=True, default="")
    note = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["id"]


class Investigation(models.Model):
    assigned_to = models.ForeignKey(settings.AUTH_USER_MODEL, null=True, blank=True, on_delete=models.SET_NULL, related_name="assigned_threat_investigations")
    STATUS = [("open", "Open"), ("in_progress", "In progress"), ("closed", "Closed")]
    alert = models.OneToOneField(ThreatAlert, on_delete=models.CASCADE, related_name="investigation")
    status = models.CharField(max_length=12, choices=STATUS, default="open", db_index=True)
    title = models.CharField(max_length=300)
    summary = models.TextField()
    timeline = models.JSONField(default=list)
    hypotheses = models.JSONField(default=list)
    evidence = models.JSONField(default=dict)
    risk = models.JSONField(default=dict)
    recommended_actions = models.JSONField(default=list)
    llm = models.JSONField(default=dict)                                  # source: gemini | deterministic | deterministic_fallback
    llm_sections = models.JSONField(default=dict)
    workflow = models.ForeignKey(WorkflowRun, null=True, blank=True, on_delete=models.SET_NULL)
    # Preserve each processing workflow that contributed to this deduplicated investigation.
    observed_workflows = models.ManyToManyField(WorkflowRun, blank=True, related_name="observed_investigations")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True)

    class Meta:
        ordering = ["-id"]


class AnalystNote(models.Model):
    investigation = models.ForeignKey(Investigation, on_delete=models.CASCADE, related_name="notes")
    author = models.CharField(max_length=150)
    text = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["id"]


class ThreatIntelEnrichment(models.Model):
    """DB-backed cache of provider answers (also the audit of what was looked up and when)."""
    ip = models.GenericIPAddressField(db_index=True)
    provider = models.CharField(max_length=30)
    status = models.CharField(max_length=15)
    data = models.JSONField(default=dict)
    fetched_at = models.DateTimeField(db_index=True)

    class Meta:
        constraints = [models.UniqueConstraint(fields=["ip", "provider"], name="one_enrichment_per_ip_provider")]


class CloudConnection(models.Model):
    PROVIDERS = [("aws", "AWS"), ("azure", "Azure"), ("gcp", "Google Cloud")]
    provider = models.CharField(max_length=10, choices=PROVIDERS, unique=True)
    last_test_ok = models.BooleanField(null=True, blank=True)
    last_checked_at = models.DateTimeField(null=True, blank=True)
    last_sync_at = models.DateTimeField(null=True, blank=True)
    last_error = models.TextField(blank=True, default="")
    events_imported = models.PositiveBigIntegerField(default=0)
    identity = models.CharField(max_length=300, blank=True, default="")      # non-secret account/project label


class CloudEvent(models.Model):
    provider = models.CharField(max_length=10, db_index=True)
    event_time = models.DateTimeField(null=True, blank=True, db_index=True)
    imported_at = models.DateTimeField(auto_now_add=True, db_index=True)
    source_ip = models.GenericIPAddressField(null=True, blank=True, db_index=True)
    destination_ip = models.GenericIPAddressField(null=True, blank=True, db_index=True)
    source_port = models.PositiveIntegerField(null=True, blank=True)
    destination_port = models.PositiveIntegerField(null=True, blank=True)
    protocol = models.PositiveSmallIntegerField(null=True, blank=True)
    packets = models.PositiveBigIntegerField(default=0)
    bytes = models.PositiveBigIntegerField(default=0)
    action = models.CharField(max_length=12, blank=True, default="")
    duration_seconds = models.FloatField(default=0.0)
    collection_mode = models.CharField(max_length=30, default="api_ingest")
    raw_ref = models.JSONField(default=dict)
    analysed = models.BooleanField(default=False, db_index=True)

    class Meta:
        ordering = ["-id"]


class CloudLog(models.Model):
    provider = models.CharField(max_length=10, db_index=True)
    level = models.CharField(max_length=8)
    message = models.TextField()
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-id"]


class ModelVersion(models.Model):
    name = models.CharField(max_length=80)
    kind = models.CharField(max_length=15)                               # supervised | unsupervised
    algorithm = models.CharField(max_length=60)
    version = models.CharField(max_length=40)
    artifact_path = models.CharField(max_length=500)
    metrics = models.JSONField(default=dict)
    is_active = models.BooleanField(default=True)
    registered_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-id"]
        constraints = [models.UniqueConstraint(fields=["name", "version"], name="unique_model_version")]


class AuditLog(models.Model):
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    actor = models.CharField(max_length=150)
    action = models.CharField(max_length=60, db_index=True)
    target_type = models.CharField(max_length=40, blank=True, default="")
    target_id = models.CharField(max_length=60, blank=True, default="")
    details = models.JSONField(default=dict)
    remote_addr = models.CharField(max_length=64, blank=True, default="")

    class Meta:
        ordering = ["-id"]


class EvaluationDataset(models.Model):
    """Immutable metadata for a dataset used in a model evaluation."""
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="evaluation_datasets")
    name = models.CharField(max_length=255)
    original_filename = models.CharField(max_length=255)
    stored_path = models.CharField(max_length=1000)
    sha256 = models.CharField(max_length=64, db_index=True)
    size_bytes = models.PositiveBigIntegerField(default=0)
    row_count = models.PositiveBigIntegerField(default=0)
    feature_count = models.PositiveIntegerField(default=0)
    columns = models.JSONField(default=list)
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["owner", "-created_at"], name="evalds_owner_created_idx")]


class ModelEvaluation(models.Model):
    STATUS = [("queued", "Queued"), ("running", "Running"), ("completed", "Completed"), ("failed", "Failed")]
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="model_evaluations")
    dataset = models.ForeignKey(EvaluationDataset, on_delete=models.CASCADE, related_name="evaluations")
    model_version = models.ForeignKey(ModelVersion, null=True, blank=True, on_delete=models.SET_NULL, related_name="evaluations")
    model_name = models.CharField(max_length=100)
    model_version_label = models.CharField(max_length=80, blank=True, default="")
    model_hash = models.CharField(max_length=64, blank=True, default="")
    status = models.CharField(max_length=12, choices=STATUS, default="queued", db_index=True)
    split_details = models.JSONField(default=dict)
    metrics = models.JSONField(default=dict)
    curves = models.JSONField(default=dict)
    confusion_matrix = models.JSONField(default=dict)
    feature_importance = models.JSONField(default=dict)
    threshold_method = models.CharField(max_length=50, blank=True, default="")
    imbalance_strategy = models.CharField(max_length=50, blank=True, default="")
    training_duration_seconds = models.FloatField(null=True, blank=True)
    evaluation_duration_seconds = models.FloatField(null=True, blank=True)
    reliability_warnings = models.JSONField(default=list)
    result = models.JSONField(default=dict)
    error = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)
    started_at = models.DateTimeField(null=True, blank=True)
    finished_at = models.DateTimeField(null=True, blank=True)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["owner", "-created_at"], name="eval_owner_created_idx"), models.Index(fields=["status", "created_at"], name="eval_status_created_idx")]


class PredictionExplanation(models.Model):
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="prediction_explanations")
    evaluation = models.ForeignKey(ModelEvaluation, null=True, blank=True, on_delete=models.CASCADE, related_name="explanations")
    flow = models.ForeignKey(NetworkFlow, null=True, blank=True, on_delete=models.CASCADE, related_name="explanations")
    model_name = models.CharField(max_length=100)
    method = models.CharField(max_length=40)
    explanation = models.JSONField(default=dict)
    limitations = models.TextField(blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-id"]


class ThreatIntelRecord(models.Model):
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="threat_intel_records")
    indicator_type = models.CharField(max_length=12)
    indicator = models.CharField(max_length=2048, db_index=True)
    provider = models.CharField(max_length=30, db_index=True)
    status = models.CharField(max_length=20)
    data = models.JSONField(default=dict)
    checked_at = models.DateTimeField(auto_now_add=True, db_index=True)

    class Meta:
        ordering = ["-id"]
        indexes = [models.Index(fields=["indicator", "provider", "-checked_at"], name="ti_ind_provider_checked_idx")]


class ChatConversation(models.Model):
    """A user's persistent Gemini conversation. Strictly owner-scoped; never shared between users."""
    owner = models.ForeignKey(settings.AUTH_USER_MODEL, on_delete=models.CASCADE, related_name="chat_conversations")
    title = models.CharField(max_length=200, default="New conversation")
    module = models.CharField(max_length=30, blank=True, default="")
    created_at = models.DateTimeField(auto_now_add=True)
    updated_at = models.DateTimeField(auto_now=True, db_index=True)

    class Meta:
        ordering = ["-updated_at", "-id"]


class ChatMessage(models.Model):
    ROLE = [("user", "User"), ("assistant", "Assistant")]
    conversation = models.ForeignKey(ChatConversation, on_delete=models.CASCADE, related_name="messages")
    role = models.CharField(max_length=10, choices=ROLE)
    content = models.TextField()
    status = models.CharField(max_length=10, default="ok")                 # ok | error
    error_code = models.CharField(max_length=40, blank=True, default="")
    model_name = models.CharField(max_length=80, blank=True, default="")
    module = models.CharField(max_length=30, blank=True, default="")
    context_used = models.JSONField(default=list)                          # names of data sections sent as context (not the data)
    notes = models.JSONField(default=list)                                 # automated verification warnings
    created_at = models.DateTimeField(auto_now_add=True)

    class Meta:
        ordering = ["id"]
