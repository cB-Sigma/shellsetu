# Cloud KMS (experimental)

You already keep keys in AWS KMS, Google Cloud KMS or Azure Key Vault. The [built-in CA](built-in-ca.md) can keep its
private key there: the relay asks the service for the key's public half once and for every signature, and never holds
the key. A compromised relay can still sign while it is compromised, but it cannot copy the key, and the service's
audit log (CloudTrail, Cloud Audit Logs, Key Vault diagnostic logs) records every signature.

!!! warning "Experimental"
    The AWS KMS, Google Cloud KMS and Azure Key Vault signers are tested against stand-ins of those services, not
    against the services themselves, and the relay says so at startup. Before relying on one, check it once end to
    end: start the relay with the key, read `GET /api/v1/certificates/ca` and put that line in a test server's
    `TrustedUserCAKeys`, sign in, connect to that server, and find the signature in the service's audit log.

## What it gives you

Everything the [built-in CA](built-in-ca.md) does (policy, lifetime, serials, rate limit, the public key route), with
the key in a service you already audit.

## Prerequisites

- [Sign-in](../identity/oidc.md) on, and the built-in CA's policy settings (`LOCAL_CA_PRINCIPALS` or
  `LOCAL_CA_USER_PRINCIPAL`).
- A workload identity for the relay in that cloud. The relay has **no key setting**: it uses the SDK's standard
  credentials.

## Keys and permissions

| Service | CA key | Credentials | Least privilege, on that one key |
| --- | --- | --- | --- |
| AWS KMS | `SIGN_VERIFY`, spec `ECC_NIST_P256`, `ECC_NIST_P384`, `RSA_3072`, `RSA_4096` or `ECC_NIST_EDWARDS25519` | the default chain: IRSA / EKS Pod Identity, the task or instance role, the environment. The region is the ARN's | `kms:GetPublicKey`, `kms:Sign` |
| Google Cloud KMS | `ASYMMETRIC_SIGN` key version of `EC_SIGN_P256_SHA256`, `EC_SIGN_P384_SHA384`, `RSA_SIGN_PKCS1_3072_SHA256`, `RSA_SIGN_PKCS1_4096_SHA256`, `RSA_SIGN_PKCS1_4096_SHA512` or `EC_SIGN_ED25519` | Application Default Credentials: GKE Workload Identity, the attached service account | `roles/cloudkms.signerVerifier` on the key (or `cloudkms.cryptoKeyVersions.useToSign` and `.viewPublicKey`) |
| Azure Key Vault / Managed HSM | `EC`/`EC-HSM` on P-256 or P-384, or `RSA`/`RSA-HSM` of at least 3072 bits, allowing `sign`. No Ed25519 | `DefaultAzureCredential`: AKS workload identity, a managed identity, the environment | `get` and `sign` key permissions, or the role *Key Vault Crypto User* scoped to the key |

Never `ssh-rsa` (SHA-1), never RSA-PSS, no other curve.

### Create a key

=== "AWS KMS"

    ```sh
    aws kms create-key --key-usage SIGN_VERIFY --key-spec ECC_NIST_EDWARDS25519 \
      --description "ShellSetu SSH CA" --query KeyMetadata.Arn --output text
    ```

    Then allow the relay's role `kms:GetPublicKey` and `kms:Sign` on that key ARN only.

=== "Google Cloud KMS"

    ```sh
    gcloud kms keyrings create shellsetu --location global
    gcloud kms keys create ssh-ca --keyring shellsetu --location global \
      --purpose asymmetric-signing --default-algorithm ec-sign-ed25519
    gcloud kms keys add-iam-policy-binding ssh-ca --keyring shellsetu --location global \
      --member "serviceAccount:<relay-sa>@<project>.iam.gserviceaccount.com" \
      --role roles/cloudkms.signerVerifier
    ```

=== "Azure Key Vault"

    ```sh
    az keyvault key create --vault-name <vault> --name shellsetu-ssh-ca --kty EC --curve P-256 --ops sign verify
    ```

    Then give the relay's managed identity *Key Vault Crypto User* on that key, or `get` and `sign` key permissions.

## ShellSetu settings

```sh
CERT_ISSUER=local
LOCAL_CA_KEY=awskms:arn:aws:kms:eu-central-1:111122223333:key/<key-id>
# or: LOCAL_CA_KEY=gcpkms:projects/<p>/locations/<l>/keyRings/<r>/cryptoKeys/<k>/cryptoKeyVersions/<n>
# or: LOCAL_CA_KEY=azurekv:https://<vault>.vault.azure.net/keys/<name>/<version>
LOCAL_CA_PRINCIPALS=deploy
LOCAL_CA_REQUIRED_CLAIM=groups=ssh-users
```

An AWS key is named by its ARN, not an alias. A Google Cloud or Azure key is pinned to a version.

## Check it works

At startup nothing is asked of the service. The log says:

1. `the CA key is in a cloud key service; its fingerprint is logged once it has been read key_source=awskms key=…`;
2. the background check reads the public key: `the CA public key was read from the key service … ca_fingerprint=SHA256:…`,
   then `certificate issuer reachable issuer=local`.

Until then, or while the key cannot be used, nothing is signed (503) and `GET /api/v1/certificates/ca` answers 404:
it fails closed. Then do the end-to-end check in the warning above.

## Troubleshooting

| Log line | Cause and fix |
| --- | --- |
| `the CA public key could not be read from the key service; nothing is signed until it is … cause=…` | the relay's identity cannot reach or read the key |
| `certificate issuer unreachable … cause=…` | unreachable, no permission, or a refused key type |
| `… has no gcpkms support` | the relay was built without that provider (`-tags no_gcpkms`) |

Every call is bounded to 5 seconds; AWS and Azure retry at most once, Google Cloud KMS not at all. Every signature is
verified against the public key before it is used.

## Rotating

Trust the new public key on the servers first, then change `LOCAL_CA_KEY`.

## Limits

- Experimental, as above.
- Azure Key Vault has no Ed25519 keys.
- The three SDKs make the binary larger; each is behind a build tag that is on by default
  (`go build -tags no_gcpkms,no_azurekv ./cmd/server` leaves two out). The published image has all three.
