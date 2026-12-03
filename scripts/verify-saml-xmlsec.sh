#!/bin/sh
# verify-saml-xmlsec.sh DIR: independent check of aja's SAML signature with xmlsec1
# (a different implementation from the goxmldsig library that signs). DIR holds
#   cert.pem  the signing certificate
#   good.xml  a Response as aja signs it: xmlsec1 must verify its Assertion
#   bad.xml   the same with one byte of the signed Assertion changed: must NOT verify
# Exit 0 only if good verifies and bad is refused. Run by the Go test
# TestAssertionXMLSec (AJA_XMLSEC=1), which the CI test job runs with xmlsec1 installed.
set -eu
dir=${1:?usage: verify-saml-xmlsec.sh DIR}
command -v xmlsec1 >/dev/null || { echo "xmlsec1 is not installed" >&2; exit 2; }
# --trusted-pem, not --pubkey-cert-pem: xmlsec1 1.3 searches keys strictly and does not match
# a bare public key to the certificate in the document. --trusted-pem works on 1.2 and 1.3.
verify() {
  xmlsec1 --verify --id-attr:ID urn:oasis:names:tc:SAML:2.0:assertion:Assertion \
    --trusted-pem "$dir/cert.pem" "$dir/$1"
}
if ! verify good.xml >"$dir/good.out" 2>&1; then
  echo "xmlsec1 did not verify the generated assertion:" >&2
  cat "$dir/good.out" >&2
  exit 1
fi
grep -Eq '^(OK|Verification status: OK)$' "$dir/good.out" || { echo "xmlsec1 gave no OK for good.xml" >&2; cat "$dir/good.out" >&2; exit 1; }
if verify bad.xml >"$dir/bad.out" 2>&1; then
  echo "xmlsec1 verified a tampered assertion" >&2
  exit 1
fi
echo "xmlsec1: generated assertion verifies, tampered assertion is refused"
