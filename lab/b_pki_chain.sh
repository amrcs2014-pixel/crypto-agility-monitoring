#!/bin/bash
# Review r3 (M4d): certificate chains root -> intermediate -> leaf for ECDSA P-256 and ML-DSA-65.
# The server presents leaf + intermediate (pki/chain_<alg>.crt); clients trust the root (pki/chainca_<alg>.crt).
B=${LAB:-/opt/p1920b}; export LD_LIBRARY_PATH=$B/ossl4/lib; O=$B/ossl4/bin/openssl
cd $B/pki || exit 1
printf "basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign\n" > ext_int.cnf
printf "subjectAltName=DNS:www.example.test,DNS:public.example.test\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\n" > ext_leaf.cnf
for alg in ecdsa mldsa; do
  if [ $alg = ecdsa ]; then K="-newkey ec -pkeyopt ec_paramgen_curve:P-256"; else K="-newkey ML-DSA-65"; fi
  $O req -x509 $K -nodes -days 3650 -subj "/CN=Chain Root $alg" -keyout chainroot_$alg.key -out chainca_$alg.crt 2>/dev/null
  $O req $K -nodes -subj "/CN=Chain Intermediate $alg" -keyout chainint_$alg.key -out chainint_$alg.csr 2>/dev/null
  $O x509 -req -in chainint_$alg.csr -CA chainca_$alg.crt -CAkey chainroot_$alg.key -CAcreateserial -days 3650 \
     -extfile ext_int.cnf -out chainint_$alg.crt 2>/dev/null
  $O req $K -nodes -subj "/CN=www.example.test" -keyout chainleaf_$alg.key -out chainleaf_$alg.csr 2>/dev/null
  $O x509 -req -in chainleaf_$alg.csr -CA chainint_$alg.crt -CAkey chainint_$alg.key -CAcreateserial -days 3650 \
     -extfile ext_leaf.cnf -out chainleaf_$alg.crt 2>/dev/null
  cat chainleaf_$alg.crt chainint_$alg.crt > chain_$alg.crt
  if [ $alg = mldsa ]; then
    $O pkey -in chainleaf_$alg.key -provparam ml-dsa.output_formats=seed-only -out chain_${alg}_seed.key
  else
    cp chainleaf_$alg.key chain_${alg}_seed.key
  fi
  $O verify -CAfile chainca_$alg.crt -untrusted chainint_$alg.crt chainleaf_$alg.crt
  echo "$alg: leaf DER $($O x509 -in chainleaf_$alg.crt -outform DER | wc -c) B, intermediate DER $($O x509 -in chainint_$alg.crt -outform DER | wc -c) B"
done
