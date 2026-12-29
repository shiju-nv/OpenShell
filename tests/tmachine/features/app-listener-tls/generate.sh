# SPDX-License-Identifier: Apache-2.0

# Disposable test credentials. Only the public CA and the listener Secret
# go into the layer; the signing key stays in the build directory.
mkdir "$out"
# A guest's clock can lag the Nix builder that generated the cached layer.
valid_from=20250101000000Z
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -not_before "$valid_from" -days 3650 \
  -subj /CN=openshell-app-listener-e2e-ca -keyout ca.key -out "$out/ca.crt" \
  -addext 'basicConstraints=critical,CA:TRUE'
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
  -subj '/CN=*.services.example.com' -keyout tls.key -out tls.csr
openssl x509 -req -in tls.csr -CA "$out/ca.crt" -CAkey ca.key -CAserial ca.srl -CAcreateserial \
  -not_before "$valid_from" -days 3650 -out tls.crt -extfile <(printf '%s\n' \
    'basicConstraints=critical,CA:FALSE' \
    'extendedKeyUsage=serverAuth' \
    'subjectAltName=DNS:*.services.example.com')
cat > "$out/secret.yaml" <<'EOF'
apiVersion: v1
kind: Namespace
metadata:
  name: openshell
---
EOF
jq -n --rawfile cert tls.crt --rawfile key tls.key '{
  apiVersion: "v1", kind: "Secret", type: "kubernetes.io/tls",
  metadata: {name: "openshell-app-tls", namespace: "openshell"},
  stringData: {"tls.crt": $cert, "tls.key": $key}
}' >> "$out/secret.yaml"
