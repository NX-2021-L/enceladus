"""RED fixture: a new unbounded dimension on both emission shapes (must be flagged)."""
import json


def emit_emf(cw, value):
    print(json.dumps({"_aws": {"CloudWatchMetrics": [{"Namespace": "X/Y", "Dimensions": [["RecordId"]],
                                                       "Metrics": [{"Name": "m", "Unit": "Count"}]}]},
                      "RecordId": value, "m": 1}))
    cw.put_metric_data(Namespace="X/Y", MetricData=[{"MetricName": "m", "Value": 1,
                                                     "Dimensions": [{"Name": "UserEmail", "Value": value}]}])
