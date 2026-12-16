#!/usr/bin/env bash

# Checks that --allow-symlinks is deprecated on signing commands: the help
# text is marked and signing with the option warns but still succeeds, while
# verification keeps the option undeprecated and warning-free.

DIR=${PWD}/$(dirname "$0")
TMPDIR=$(mktemp -d) || exit 1
MODELDIR="${TMPDIR}/model"
sigfile="${TMPDIR}/model.sig"

cleanup()
{
	rm -rf "${TMPDIR}"
}
trap cleanup EXIT QUIT

mkdir "${MODELDIR}" || exit 1
echo "signme-1" > "${MODELDIR}/signme-1"

echo "Testing '--allow-symlinks' deprecation on signing"

if ! ${DIR}/model-signing sign key --help | grep -q "\[DEPRECATED\]"; then
	echo "Error: 'sign key --help' does not mark --allow-symlinks as deprecated"
	exit 1
fi

if ${DIR}/model-signing verify key --help | grep -q "\[DEPRECATED\]"; then
	echo "Error: 'verify key --help' must not mark --allow-symlinks as deprecated"
	exit 1
fi

if ! out=$(${DIR}/model-signing \
	sign key \
	--signature "${sigfile}" \
	--private-key ./keys/certificate/signing-key.pem \
	--allow-symlinks \
	"${MODELDIR}" 2>&1); then
	echo "Error: 'sign key --allow-symlinks' failed"
	echo "${out}"
	exit 1
fi

if ! grep -qi "deprecated" <<< "${out}"; then
	echo "Error: signing with --allow-symlinks printed no deprecation warning"
	echo "${out}"
	exit 1
fi

rm -f "${sigfile}"

if ! out=$(${DIR}/model-signing \
	sign key \
	--signature "${sigfile}" \
	--private-key ./keys/certificate/signing-key.pem \
	"${MODELDIR}" 2>&1); then
	echo "Error: 'sign key' without --allow-symlinks failed"
	echo "${out}"
	exit 1
fi

if grep -qi "deprecated" <<< "${out}"; then
	echo "Error: signing without --allow-symlinks printed a deprecation warning"
	echo "${out}"
	exit 1
fi

exit 0
