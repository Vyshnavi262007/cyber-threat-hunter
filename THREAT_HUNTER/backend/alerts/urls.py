from django.urls import path
from . import analysis_views, views, platform_views

# Read-only and scoring endpoints only. There are deliberately NO endpoints that block,
# isolate, quarantine or otherwise act on a host, user or account.
urlpatterns = [
    path("health/", views.HealthView.as_view(), name="health"),
    path("hybrid-cloud/", platform_views.HybridCloudView.as_view(), name="hybrid-cloud"),
    path("hybrid-cloud/aws-ingest/", platform_views.AwsFlowIngestView.as_view(), name="aws-flow-ingest"),
    path("hybrid-cloud/aws-collect/", platform_views.AwsFlowCollectView.as_view(), name="aws-flow-collect"),
    path("score/", views.ScoreView.as_view(), name="score"),
    path("alerts/", views.AlertListView.as_view(), name="alert-list"),
    path("alerts/<int:pk>/", views.AlertDetailView.as_view(), name="alert-detail"),
    path("summary/", views.SummaryView.as_view(), name="summary"),
    path("model-metrics/", views.ModelMetricsView.as_view(), name="model-metrics"),
    # LLM-assisted analysis (explains stored alerts; never changes them) and human investigation notes
    path("llm/status/", analysis_views.LlmStatusView.as_view(), name="llm-status"),
    path("alerts/<int:pk>/analyze/", analysis_views.AlertAnalyzeView.as_view(), name="alert-analyze"),
    path("alerts/<int:pk>/analysis/", analysis_views.AlertAnalysisView.as_view(), name="alert-analysis"),
    path("alerts/<int:pk>/investigation/", analysis_views.AlertInvestigationView.as_view(), name="alert-investigation"),
    path("alerts/<int:pk>/orchestrated-investigation/", analysis_views.AlertOrchestratedInvestigationView.as_view(), name="alert-orchestrated-investigation"),
]
