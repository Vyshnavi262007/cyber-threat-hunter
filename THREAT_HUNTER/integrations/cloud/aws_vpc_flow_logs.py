"""Parser for AWS VPC Flow Logs (version 2+ custom/default field order).

Accepts the header line emitted by AWS when custom fields are configured, or the standard
version-2 field order. Output is a provider-neutral schema. This is a parser only; credentials,
CloudWatch/S3 collection, and production IAM are intentionally not implied.
"""
import ipaddress

STANDARD_V2 = "version account-id interface-id srcaddr dstaddr srcport dstport protocol packets bytes start end action log-status".split()


def _valid_ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except (ValueError, TypeError):
        return None


def parse_line(line, fields=None):
    line = str(line).strip()
    if not line or line.startswith("#"):
        return None
    names = fields or STANDARD_V2
    values = line.split()
    if len(values) != len(names):
        raise ValueError(f"Expected {len(names)} fields from VPC Flow Logs schema, got {len(values)}")
    row = dict(zip(names, values))
    if row.get("log-status") in {"SKIPDATA"}:
        return {"source_provider": "aws_vpc_flow_logs", "source_status": row["log-status"], "usable": False, "reason": "AWS reported skipped log data"}
    if row.get("action") not in {"ACCEPT", "REJECT"}:
        raise ValueError("Unsupported AWS flow action")
    src, dst = _valid_ip(row.get("srcaddr")), _valid_ip(row.get("dstaddr"))
    if not src or not dst:
        raise ValueError("Invalid source or destination IP")
    try:
        record = {"destination_port": int(row["dstport"]), "source_port": int(row["srcport"]),
                  "protocol": int(row["protocol"]), "packets": int(row["packets"]), "bytes": int(row["bytes"]),
                  "start_epoch": int(row["start"]), "end_epoch": int(row["end"])}
    except (KeyError, ValueError) as exc:
        raise ValueError("VPC flow numeric fields are invalid") from exc
    if not (0 <= record["destination_port"] <= 65535 and 0 <= record["source_port"] <= 65535):
        raise ValueError("Port must be between 0 and 65535")
    if min(record["packets"], record["bytes"], record["start_epoch"], record["end_epoch"]) < 0:
        raise ValueError("Counters and timestamps must be non-negative")
    if record["end_epoch"] < record["start_epoch"]:
        raise ValueError("Flow end time precedes start time")
    return {"source_provider": "aws_vpc_flow_logs", "source_status": row.get("log-status", "UNKNOWN"),
            "usable": True, "source_ip": src, "destination_ip": dst, "action": row["action"], **record,
            "duration_seconds": record["end_epoch"] - record["start_epoch"],
            "bytes_per_packet": round(record["bytes"] / max(record["packets"], 1), 4),
            "collection_mode": "parsed_fixture_or_export", "scoring_status": "not_scored"}


def parse_text(text, fields=None):
    records = []
    for line_number, line in enumerate(str(text).splitlines(), start=1):
        if not line.strip() or line.startswith("#"):
            continue
        try:
            item = parse_line(line, fields)
        except ValueError as exc:
            raise ValueError(f"Line {line_number}: {exc}") from exc
        if item is not None:
            records.append(item)
    return records
