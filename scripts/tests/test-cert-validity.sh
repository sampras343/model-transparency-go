#!/usr/bin/env bash

# Verifies that certificate signing rejects certificates outside their
# validity window (expired or not yet valid) with an explicit error before
# any signing work, and that valid certificates sign normally.

DIR=${PWD}/$(dirname "$0")
TMPDIR=$(mktemp -d) || exit 1
model="${TMPDIR}/model"
sigfile="${TMPDIR}/model.sig"
mkdir -p "${model}" || exit 1
echo "model-weights-data" > "${model}/weights.bin"

cleanup()
{
	rm -rf "${TMPDIR}"
}
trap cleanup EXIT QUIT

# Generate a leaf key and certificates with controlled validity windows via
# a minimal `openssl ca` setup (`openssl req -x509` cannot backdate).
cakey="${TMPDIR}/cakey.pem"
cadir="${TMPDIR}/ca"
mkdir -p "${cadir}/newcerts" || exit 1
touch "${cadir}/index.txt"
echo 1000 >"${cadir}/serial"
openssl ecparam -name prime256v1 -genkey -noout -out "${cakey}" 2>/dev/null || exit 1
openssl req -new -x509 -key "${cakey}" -out "${cadir}/cacert.pem" -subj "/CN=test-ca" -days 3650 2>/dev/null || exit 1

cat >"${cadir}/openssl.cnf" <<EOF
[ ca ]
default_ca = CA_default
[ CA_default ]
dir = ${cadir}
unique_subject = no
database = \$dir/index.txt
new_certs_dir = \$dir/newcerts
serial = \$dir/serial
private_key = ${cakey}
certificate = ${cadir}/cacert.pem
default_md = sha256
policy = policy_any
[ policy_any ]
commonName = supplied
EOF

leafkey="${TMPDIR}/leafkey.pem"
openssl ecparam -name prime256v1 -genkey -noout -out "${leafkey}" 2>/dev/null || exit 1
openssl req -new -key "${leafkey}" -out "${TMPDIR}/leaf.csr" -subj "/CN=test-signer" 2>/dev/null || exit 1

# Expired certificate (valid 2020-2021)
openssl ca -config "${cadir}/openssl.cnf" -in "${TMPDIR}/leaf.csr" -out "${TMPDIR}/expired.pem" \
	-batch -notext -startdate 20200101000000Z -enddate 20210101000000Z 2>/dev/null || exit 1

# Not-yet-valid certificate (valid 2035-2050)
openssl ca -config "${cadir}/openssl.cnf" -in "${TMPDIR}/leaf.csr" -out "${TMPDIR}/future.pem" \
	-batch -notext -startdate 20350101000000Z -enddate 20500101000000Z 2>/dev/null || exit 1

# Valid certificate (valid from now for 365 days)
openssl ca -config "${cadir}/openssl.cnf" -in "${TMPDIR}/leaf.csr" -out "${TMPDIR}/valid.pem" \
	-batch -notext -days 365 2>/dev/null || exit 1

echo "Testing 'sign certificate' with an expired certificate fails"
if output=$("${DIR}/model-signing" \
	sign certificate \
	--signature "${sigfile}" \
	--private-key "${leafkey}" \
	--signing-certificate "${TMPDIR}/expired.pem" \
	--certificate-chain "${cadir}/cacert.pem" \
	"${model}" 2>&1); then
	echo "Error: 'sign certificate' with an expired certificate should fail"
	exit 1
fi
if ! grep -q "expired" <<<"${output}"; then
	echo "Error: expected expired-certificate error, got: ${output}"
	exit 1
fi
rm -f "${sigfile}"

echo "Testing 'sign certificate' with a not-yet-valid certificate fails"
if output=$("${DIR}/model-signing" \
	sign certificate \
	--signature "${sigfile}" \
	--private-key "${leafkey}" \
	--signing-certificate "${TMPDIR}/future.pem" \
	--certificate-chain "${cadir}/cacert.pem" \
	"${model}" 2>&1); then
	echo "Error: 'sign certificate' with a not-yet-valid certificate should fail"
	exit 1
fi
if ! grep -q "not yet valid" <<<"${output}"; then
	echo "Error: expected not-yet-valid-certificate error, got: ${output}"
	exit 1
fi
rm -f "${sigfile}"

echo "Testing 'sign certificate' with a valid certificate succeeds"
if ! "${DIR}/model-signing" \
	sign certificate \
	--signature "${sigfile}" \
	--private-key "${leafkey}" \
	--signing-certificate "${TMPDIR}/valid.pem" \
	--certificate-chain "${cadir}/cacert.pem" \
	"${model}"; then
	echo "Error: 'sign certificate' with a valid certificate failed"
	exit 1
fi

echo "PASS: certificate validity window checks"
