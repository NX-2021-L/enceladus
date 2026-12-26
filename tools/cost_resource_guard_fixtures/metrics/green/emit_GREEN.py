"""GREEN fixture: only allow-listed dimensions on both emission shapes (must pass)."""
import json


def emit_emf(cw, value):
    print(json.dumps({"_aws": {"CloudWatchMetrics": [{"Namespace": "X/Y", "Dimensions": [["tool"]],
                                                       "Metrics": [{"Name": "m", "Unit": "Count"}]}]},
                      "tool": value, "m": 1}))
    cw.put_metric_data(Namespace="X/Y", MetricData=[{"MetricName": "m", "Value": 1,
                                                     "Dimensions": [{"Name": "ProjectId", "Value": value}]}])
