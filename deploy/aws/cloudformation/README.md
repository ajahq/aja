# aja AWS connector: CloudFormation

aja is a SAML identity provider for AWS. It holds no AWS credentials.

- `aja-saml-provider.yaml` makes the IAM SAML provider from aja's metadata (one per account).
- `aja-target-role.yaml` makes one target role. The role trusts only that SAML provider, only for `sts:AssumeRoleWithSAML`. It refuses calls without a source identity and the `aja-request` and `aja-agent` tags.

The parameters and outputs are the same as in the Terraform modules in `../terraform`.

```sh
# 0. aja's metadata (public data)
aja aws saml-metadata --config /etc/aja/config.json > metadata.xml

# 1. the SAML provider (in each target account)
aws cloudformation deploy --stack-name aja-saml-provider \
  --template-file aja-saml-provider.yaml \
  --parameter-overrides "MetadataDocument=$(cat metadata.xml)"

aws cloudformation describe-stacks --stack-name aja-saml-provider \
  --query 'Stacks[0].Outputs'

# 2. a target role (in each target account)
aws cloudformation deploy --stack-name aja-s3-read \
  --template-file aja-target-role.yaml --capabilities CAPABILITY_NAMED_IAM \
  --parameter-overrides RoleName=aja-s3-read \
    SamlProviderArn=arn:aws:iam::123456789012:saml-provider/aja \
    PolicyActions=s3:GetObject,s3:ListBucket \
    PolicyResources=arn:aws:s3:::example-bucket,arn:aws:s3:::example-bucket/*
```

For many accounts, deploy both templates as CloudFormation StackSets (service-managed, to an organizational unit) with the same parameters. The role ARN and the provider ARN are then the same in each account except the account ID.
