# Single account

This example makes the SAML provider for aja and one target role (`aja-s3-read`, read-only on one bucket) in the same account.

```sh
aja aws saml-metadata --config /etc/aja/config.json > metadata.xml
terraform init
terraform apply -var bucket_name=example-bucket -var metadata_file=metadata.xml
terraform output -raw aja_account_snippet
```

- aja holds no AWS credentials. The SAML provider holds only aja's public signing certificate. Nothing secret is in the state.
- Put `aja_account_snippet` in the Targets text of aja (`targets.aja`). It is an `aws_account` block.
- To use more accounts, apply `aja-saml-provider` and `aja-target-role` in each account with a provider for that account.
