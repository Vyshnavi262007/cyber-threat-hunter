"""Background evaluation runner using the existing leakage-aware ml.evaluation_suite."""
import hashlib, logging, threading, time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from django.db import close_old_connections
from django.utils import timezone
from hunter.models import ModelEvaluation

log=logging.getLogger(__name__)
pool=ThreadPoolExecutor(max_workers=1,thread_name_prefix='model-evaluation')

def submit(evaluation_id): pool.submit(run,evaluation_id)

def run(evaluation_id):
    close_old_connections(); obj=ModelEvaluation.objects.select_related('dataset','owner').get(pk=evaluation_id)
    start=time.perf_counter(); obj.status='running'; obj.started_at=timezone.now(); obj.save(update_fields=['status','started_at'])
    try:
        from ml.evaluation_suite import load_features_from_csv, run_evaluation
        path=Path(obj.dataset.stored_path)
        digest_hash=hashlib.sha256()
        with path.open('rb') as source:
            for chunk in iter(lambda: source.read(1024*1024), b''): digest_hash.update(chunk)
        digest=digest_hash.hexdigest()
        if digest != obj.dataset.sha256: raise ValueError('Dataset file hash changed after upload; evaluation cancelled.')
        X, labels, tv=load_features_from_csv(path)
        obj.dataset.row_count=int(len(X)); obj.dataset.feature_count=int(X.shape[1]); obj.dataset.columns=list(X.columns); obj.dataset.save(update_fields=['row_count','feature_count','columns'])
        if len(X)<100: raise ValueError('At least 100 valid rows are required for a reliable split.')
        if len(set(labels))<2: raise ValueError('Evaluation dataset must contain benign and attack labels.')
        report=run_evaluation(X,labels,seed=42,quick=False,threshold_method=obj.threshold_method or 'max_f1',
            time_values=tv if tv is not None and not __import__('pandas').isna(tv).any() else None,
            dataset_name=obj.dataset.name,dataset_sha256=digest)
        obj.result=report; obj.split_details=report.get('split',{}); obj.reliability_warnings=report.get('limitations',[])
        # Store selected model's real held-out metrics; all models remain in result for comparison.
        selected=next((v for v in report.get('models',{}).values() if v.get('status')=='evaluated'),None)
        if selected:
            obj.metrics=selected.get('test',{}); obj.curves=selected.get('curves_test',{}); obj.confusion_matrix=obj.metrics.get('confusion_matrix',{})
            obj.feature_importance=selected.get('feature_importance_permutation_validation') or selected.get('feature_importance_native') or {}
            obj.model_version_label=selected.get('model_version','')
            obj.model_hash=hashlib.sha256(obj.model_version_label.encode()).hexdigest()
            obj.training_duration_seconds=selected.get('training_time_s'); obj.model_name=next(k for k,v in report['models'].items() if v is selected)
            from hunter.models import ModelVersion
            for model_name, model_result in report.get('models', {}).items():
                if model_result.get('status') != 'evaluated': continue
                version_label=model_result.get('model_version','')
                version_hash=hashlib.sha256(version_label.encode()).hexdigest()
                mv,_=ModelVersion.objects.get_or_create(name=model_name,version=version_label,defaults={
                    'kind':model_result.get('kind','supervised'),'algorithm':model_name,'artifact_path':'',
                    'metrics':model_result.get('test',{}),'is_active':False})
                if model_name == obj.model_name: obj.model_version=mv
        obj.evaluation_duration_seconds=time.perf_counter()-start; obj.status='completed'; obj.finished_at=timezone.now(); obj.save()
    except Exception as exc:
        log.exception('Model evaluation %s failed',evaluation_id); obj.status='failed'; obj.error=f'{type(exc).__name__}: {str(exc)[:1000]}'; obj.finished_at=timezone.now(); obj.evaluation_duration_seconds=time.perf_counter()-start; obj.save()
    finally: close_old_connections()
