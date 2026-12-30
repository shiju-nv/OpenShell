# SPDX-License-Identifier: Apache-2.0

# Disposable fixture only. Cached layers contain the TLS and static seal keys.
: "${out:?Nix output path required}"
valid_from=20250101000000Z
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -not_before "$valid_from" -days 3650 -subj /CN=openbao-e2e-ca -keyout ca.key -out ca.crt
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj /CN=openbao-0 -keyout tls.key -out tls.csr
openssl x509 -req -in tls.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -not_before "$valid_from" -days 3650 -out tls.crt -extfile <(printf '%s\n' \
    'basicConstraints=critical,CA:FALSE' 'extendedKeyUsage=serverAuth' \
    'subjectAltName=DNS:openbao-0,DNS:openbao-0.openbao-internal.openbao.svc.cluster.local,DNS:openbao.openbao.svc,DNS:openbao.openbao.svc.cluster.local,DNS:localhost,IP:127.0.0.1')
jq -n --rawfile ca ca.crt --rawfile cert tls.crt --rawfile key tls.key \
  --arg seal "$(openssl rand -base64 32)" '{
  apiVersion: "v1", kind: "List", items: [
    {apiVersion: "v1", kind: "Secret", metadata: {namespace: "openbao", name: "openbao-tls"},
     stringData: {"ca.crt": $ca, "tls.crt": $cert, "tls.key": $key}},
    {apiVersion: "v1", kind: "Secret", metadata: {namespace: "openbao", name: "openbao-seal"},
     data: {key: $seal}},
    {apiVersion: "v1", kind: "Namespace", metadata: {name: "openshell"}},
    {apiVersion: "v1", kind: "ConfigMap", metadata: {namespace: "openshell", name: "openbao-ca"},
     data: {"ca.crt": $ca}},
    {apiVersion: "v1", kind: "Service", metadata: {namespace: "openshell", name: "openbao-0"},
     spec: {type: "ExternalName", externalName: "openbao-0.openbao-internal.openbao.svc.cluster.local"}}
  ]
}' > "$out"
