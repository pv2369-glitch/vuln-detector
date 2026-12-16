"""One bounded paid inference; requires an explicit model and consent."""
import argparse
import json
import os

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--model",required=True)
    parser.add_argument("--profile",default="vulnscan")
    parser.add_argument("--account",required=True)
    parser.add_argument("--allow-paid",action="store_true")
    args=parser.parse_args()
    if not args.allow_paid:
        parser.error("This invokes Bedrock once. Confirm with --allow-paid.")
    import boto3
    from botocore.config import Config
    session=boto3.Session(profile_name=args.profile,region_name="us-east-1")
    if session.client("sts").get_caller_identity()["Account"]!=args.account:
        parser.error("AWS account mismatch")
    client=session.client("bedrock-runtime",config=Config(connect_timeout=5,read_timeout=60,
                           retries={"total_max_attempts":1}))
    response=client.converse(modelId=args.model,
        messages=[{"role":"user","content":[{"text":"Reply with the single word OK."}]}],
        inferenceConfig={"maxTokens":32,"temperature":0})
    print(json.dumps({"model":args.model,"usage":response.get("usage"),
        "stop_reason":response.get("stopReason"),
        "response":response["output"]["message"]["content"]},indent=2))
if __name__=="__main__": main()
