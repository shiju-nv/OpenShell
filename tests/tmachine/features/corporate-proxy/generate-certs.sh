# SPDX-License-Identifier: Apache-2.0

valid_from=20250101000000Z
openssl req -x509 -newkey rsa:2048 -nodes -not_before "$valid_from" -days 3650 \
  -keyout ca-key.pem -out ca.pem \
  -subj '/CN=OpenShell test corporate proxy CA' \
  -addext 'basicConstraints=critical,CA:TRUE' \
  -addext 'keyUsage=critical,keyCertSign,cRLSign'
openssl req -newkey rsa:2048 -nodes -subj '/CN=host.openshell.internal' \
  -keyout proxy-key.pem -out proxy.csr
cat > proxy.ext <<'EXT'
basicConstraints=critical,CA:FALSE
subjectAltName=DNS:host.openshell.internal
extendedKeyUsage=serverAuth
keyUsage=critical,digitalSignature,keyEncipherment
subjectKeyIdentifier=hash
authorityKeyIdentifier=keyid
EXT
openssl x509 -req -in proxy.csr -CA ca.pem -CAkey ca-key.pem \
  -CAcreateserial -not_before "$valid_from" -days 3650 -extfile proxy.ext -out proxy.pem
cat proxy.pem ca.pem > proxy-chain.pem
