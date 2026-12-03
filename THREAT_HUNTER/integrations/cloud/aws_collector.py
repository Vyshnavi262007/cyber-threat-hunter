"""Optional one-shot AWS CloudWatch Logs collector for VPC Flow Logs.

Requires boto3 plus AWS credentials configured through the standard AWS credential chain.
This is an explicit, bounded pull; it is not a background streaming service.
"""
import os


def collect_configured_stream():
    region = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
    group = os.environ.get("AWS_VPC_FLOW_LOG_GROUP")
    stream = os.environ.get("AWS_VPC_FLOW_LOG_STREAM")
    if not region or not group or not stream:
        raise RuntimeError("Set AWS_REGION, AWS_VPC_FLOW_LOG_GROUP and AWS_VPC_FLOW_LOG_STREAM first.")
    try:
        import boto3
        from botocore.exceptions import BotoCoreError, ClientError
    except ImportError as exc:
        raise RuntimeError("Live AWS collection requires boto3. Install it with: pip install boto3") from exc
    try:
        client = boto3.client("logs", region_name=region)
        response = client.get_log_events(logGroupName=group, logStreamName=stream,
                                         startFromHead=False, limit=1000)
    except (BotoCoreError, ClientError) as exc:
        raise RuntimeError(f"AWS CloudWatch Logs request failed: {exc}") from exc
    return [event.get("message", "") for event in response.get("events", []) if event.get("message")]
