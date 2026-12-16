"""Build the REST API CloudFormation template."""
import json
from pathlib import Path

def ref(name): return {"Ref": name}
def sub(value): return {"Fn::Sub": value}
def att(name, attr): return {"Fn::GetAtt": [name, attr]}

parameters = {
    "Prefix": {"Type":"String", "Default":"vulnscan-ec", "AllowedPattern":"vulnscan(-[a-z0-9]+)?"},
    "ScanTableName": {"Type":"String"},
    "FindingsTableName": {"Type":"String"},
    "RepoIndexName": {"Type":"String","Default":"RepoCreatedIndex"},
    "ScanQueueUrl": {"Type":"String"},
    "ScanQueueArn": {"Type":"String"},
    "ReportBucketName": {"Type":"String"},
    "ArtifactBucket": {"Type":"String"},
    "ArtifactKey": {"Type":"String"},
    "AllowedOrigin": {"Type":"String","AllowedPattern":r"https?://[A-Za-z0-9.:-]+"},
    "PipelineVersion": {"Type":"String","Default":"v3"},
}
resources = {}
def add(name, typ, props, **other):
    resources[name] = {"Type":typ,"Properties":props,**other}

add("RestApi","AWS::ApiGateway::RestApi",{"Name":sub("${Prefix}-api"),
    "EndpointConfiguration":{"Types":["REGIONAL"]}})
for name,parent,part in [("Scans","RootResourceId","scans"),("Scan","Scans","{id}"),("ScanFindings","Scan","findings")]:
    add(name,"AWS::ApiGateway::Resource",{"RestApiId":ref("RestApi"),
        "ParentId":att("RestApi",parent) if name=="Scans" else ref(parent),"PathPart":part})

table = sub("arn:${AWS::Partition}:dynamodb:${AWS::Region}:${AWS::AccountId}:table/${ScanTableName}")
index = sub("arn:${AWS::Partition}:dynamodb:${AWS::Region}:${AWS::AccountId}:table/${ScanTableName}/index/${RepoIndexName}")
findings = sub("arn:${AWS::Partition}:dynamodb:${AWS::Region}:${AWS::AccountId}:table/${FindingsTableName}")
reports = sub("arn:${AWS::Partition}:s3:::${ReportBucketName}/reports/*")
def statement(actions, resource):
    return {"Effect":"Allow","Action":actions,"Resource":resource}

for name, handler, resource, method, access in [
    ("Submit","submit","Scans","POST",[
        statement(["dynamodb:PutItem","dynamodb:UpdateItem","dynamodb:GetItem"],table),
        statement(["dynamodb:Query"],index),statement(["sqs:SendMessage"],ref("ScanQueueArn"))]),
    ("Get","get","Scan","GET",[statement(["dynamodb:GetItem"],table),
                           statement(["s3:GetObject"],reports)]),
    ("Findings","findings","ScanFindings","GET",[statement(["dynamodb:Query"],findings)]),
    ("List","list_scans","Scans","GET",[statement(["dynamodb:Query"],index)])
]:
    log_name = sub("/aws/lambda/${Prefix}-"+name.lower())
    add(name+"Log","AWS::Logs::LogGroup",{"LogGroupName":log_name,"RetentionInDays":7})
    logs = statement(["logs:CreateLogStream","logs:PutLogEvents"],
        sub("arn:${AWS::Partition}:logs:${AWS::Region}:${AWS::AccountId}:log-group:/aws/lambda/${Prefix}-"+name.lower()+":*"))
    add(name+"Role","AWS::IAM::Role",{
        "AssumeRolePolicyDocument":{"Version":"2012-10-17","Statement":[{
            "Effect":"Allow","Principal":{"Service":"lambda.amazonaws.com"},"Action":"sts:AssumeRole"}]},
        "Policies":[{"PolicyName":"scan-access","PolicyDocument":{"Version":"2012-10-17",
                     "Statement":[logs,*access]}}]})
    env = {"SCAN_TABLE":ref("ScanTableName"),"REPO_INDEX":ref("RepoIndexName"),
           "ALLOWED_ORIGIN":ref("AllowedOrigin"),"PIPELINE_VERSION":ref("PipelineVersion")}
    if name=="Submit": env["QUEUE_URL"]=ref("ScanQueueUrl")
    if name=="Findings": env["FINDINGS_TABLE"]=ref("FindingsTableName")
    if name=="Get": env["REPORT_BUCKET"]=ref("ReportBucketName")
    add(name+"Function","AWS::Lambda::Function",{
        "FunctionName":sub("${Prefix}-"+name.lower()),"Runtime":"python3.12",
        "Role":att(name+"Role","Arn"),"Handler":"api.handler."+handler,
        "Code":{"S3Bucket":ref("ArtifactBucket"),"S3Key":ref("ArtifactKey")},
        "Timeout":20 if name=="Submit" else 10,"MemorySize":1024,
        "Environment":{"Variables":env}},DependsOn=[name+"Log"])
    add(name+"Method","AWS::ApiGateway::Method",{"RestApiId":ref("RestApi"),
        "ResourceId":ref(resource),"HttpMethod":method,"AuthorizationType":"NONE","ApiKeyRequired":True,
        "Integration":{"Type":"AWS_PROXY","IntegrationHttpMethod":"POST",
            "Uri":sub("arn:${AWS::Partition}:apigateway:${AWS::Region}:lambda:path/2015-03-31/functions/${"+name+"Function.Arn}/invocations")}})
    path={"Scans":"scans","Scan":"scans/*","ScanFindings":"scans/*/findings"}[resource]
    add(name+"Permission","AWS::Lambda::Permission",{
        "Action":"lambda:InvokeFunction","FunctionName":ref(name+"Function"),
        "Principal":"apigateway.amazonaws.com",
        "SourceArn":sub("arn:${AWS::Partition}:execute-api:${AWS::Region}:${AWS::AccountId}:${RestApi}/*/"+method+"/"+path)})

for resource in ["Scans","Scan","ScanFindings"]:
    headers={"Access-Control-Allow-Origin":sub("'${AllowedOrigin}'"),
             "Access-Control-Allow-Headers":"'Content-Type,X-Api-Key'",
             "Access-Control-Allow-Methods":"'GET,POST,OPTIONS'"}
    params={"method.response.header."+k:True for k in headers}
    add(resource+"Options","AWS::ApiGateway::Method",{
        "RestApiId":ref("RestApi"),"ResourceId":ref(resource),"HttpMethod":"OPTIONS",
        "AuthorizationType":"NONE","Integration":{"Type":"MOCK",
            "RequestTemplates":{"application/json":'{"statusCode": 200}'},
            "IntegrationResponses":[{"StatusCode":"200","ResponseParameters":{
                "method.response.header."+k:v for k,v in headers.items()}}]},
        "MethodResponses":[{"StatusCode":"200","ResponseParameters":params}]})
for kind in ("DEFAULT_4XX","DEFAULT_5XX"):
    add(kind.replace("_","")+"Response","AWS::ApiGateway::GatewayResponse",{
        "RestApiId":ref("RestApi"),"ResponseType":kind,
        "ResponseParameters":{"gatewayresponse.header.Access-Control-Allow-Origin":sub("'${AllowedOrigin}'")}})

add("DeploymentV2","AWS::ApiGateway::Deployment",{"RestApiId":ref("RestApi")},
    DependsOn=["SubmitMethod","GetMethod","FindingsMethod","ListMethod","ScansOptions","ScanOptions",
               "ScanFindingsOptions","SubmitPermission","GetPermission","FindingsPermission","ListPermission"])
add("Stage","AWS::ApiGateway::Stage",{"RestApiId":ref("RestApi"),"DeploymentId":ref("DeploymentV2"),
    "StageName":"v1","MethodSettings":[{"ResourcePath":"/*","HttpMethod":"*",
        "MetricsEnabled":True,"ThrottlingRateLimit":5,"ThrottlingBurstLimit":10}]})
add("Key","AWS::ApiGateway::ApiKey",{"Name":sub("${Prefix}-demo-key"),"Enabled":True})
add("Plan","AWS::ApiGateway::UsagePlan",{
    "UsagePlanName":sub("${Prefix}-demo"),"ApiStages":[{"ApiId":ref("RestApi"),"Stage":ref("Stage")}],
    "Throttle":{"RateLimit":5,"BurstLimit":10},"Quota":{"Limit":5000,"Period":"DAY"}})
add("PlanKey","AWS::ApiGateway::UsagePlanKey",{"KeyId":ref("Key"),"KeyType":"API_KEY",
    "UsagePlanId":ref("Plan")})
template={"AWSTemplateFormatVersion":"2010-09-09","Description":"Vulnerability scan API",
    "Parameters":parameters,"Resources":resources,"Outputs":{
        "ApiUrl":{"Value":sub("https://${RestApi}.execute-api.${AWS::Region}.${AWS::URLSuffix}/v1"),
                  "Export":{"Name":sub("${Prefix}-ApiUrl")}},
        "ApiKeyId":{"Value":ref("Key"),"Export":{"Name":sub("${Prefix}-ApiKeyId")}}}}
if __name__=="__main__":
    dest=Path(__file__).resolve().parents[1]/"infra"/"05-api.json"
    dest.write_text(json.dumps(template,indent=2)+"\n")
