package config

import (
	"fmt"
	"regexp"
	"strings"
)

// AWSKeychain is where the AWS Secrets Manager keychain is (KEYCHAIN_DRIVER=aws; docs/KEYCHAIN.md, "AWS Secrets
// Manager"). The page reaches AWS itself: it exchanges the person's ID token for short-lived credentials of RoleARN
// at STS and keeps one secret, SecretPrefix + the token's sub + "/keychain", in Secrets Manager. None of it is
// secret: the page is told all of it in /api/v1/config.
type AWSKeychain struct {
	// Region is the AWS region of the STS and Secrets Manager endpoints (KEYCHAIN_AWS_REGION), e.g. "eu-central-1".
	Region string
	// RoleARN is the role people's ID tokens are exchanged for (KEYCHAIN_AWS_ROLE_ARN).
	RoleARN string
	// SecretPrefix starts every person's secret name (KEYCHAIN_AWS_SECRET_PREFIX, default "shellsetu/kc/").
	SecretPrefix string
	// KMSKeyID, when set, is the KMS key a new secret is encrypted with (KEYCHAIN_AWS_KMS_KEY_ID); empty: the
	// account's default key for Secrets Manager.
	KMSKeyID string
}

const (
	keyAWSRegion       = "KEYCHAIN_AWS_REGION"
	keyAWSRoleARN      = "KEYCHAIN_AWS_ROLE_ARN"
	keyAWSSecretPrefix = "KEYCHAIN_AWS_SECRET_PREFIX"
	keyAWSKMSKeyID     = "KEYCHAIN_AWS_KMS_KEY_ID"
	// DefaultAWSSecretPrefix is KEYCHAIN_AWS_SECRET_PREFIX's default.
	DefaultAWSSecretPrefix = "shellsetu/kc/"
	partitionAWS           = "aws"
	partitionGovCloud      = "aws-us-gov"
)

var (
	awsKeys = []string{keyAWSRegion, keyAWSRoleARN, keyAWSSecretPrefix, keyAWSKMSKeyID}
	// A commercial or GovCloud region: its endpoints are <service>.<region>.amazonaws.com. China (amazonaws.com.cn)
	// and the isolated partitions have other domains and are not supported.
	awsRegion = regexp.MustCompile(`^[a-z]{2}(-gov)?-[a-z]+-[1-9][0-9]?$`)
	// An IAM role in the same partition; the path and name in IAM's own character set.
	awsRoleARN = regexp.MustCompile(`^arn:(aws|aws-us-gov):iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]{1,512}$`)
	// What a secret name may hold (Secrets Manager's own set), and nothing IAM reads as a wildcard or a variable.
	awsSecretPrefix = regexp.MustCompile(`^[A-Za-z0-9/_+=.@-]{1,256}$`)
	// A KMS key ID, multi-Region key ID, alias, or key or alias ARN.
	awsKMSKey = regexp.MustCompile(`^(arn:(aws|aws-us-gov):kms:[a-z0-9-]{1,32}:[0-9]{12}:(key|alias)/[A-Za-z0-9/_-]{1,256}|alias/[A-Za-z0-9/_-]{1,256}|(mrk-)?[0-9a-f-]{32,36})$`)
)

// awsPartition is the ARN partition of a region.
func awsPartition(region string) string {
	if strings.HasPrefix(region, "us-gov-") {
		return partitionGovCloud
	}
	return partitionAWS
}

// keychainAWS reads the KEYCHAIN_AWS_* settings for KEYCHAIN_DRIVER=aws. It returns nil, with a warning for each
// problem, when any of them is missing or invalid, or when the sign-in cannot give the page an ID token (no sign-in,
// or OIDC_TOKEN_USE=access_token): the page then has no keychain at all, never another one.
func (l *loader) keychainAWS(access Access) *AWSKeychain {
	settings := &AWSKeychain{
		Region:       l.text(keyAWSRegion),
		RoleARN:      l.text(keyAWSRoleARN),
		SecretPrefix: l.text(keyAWSSecretPrefix),
		KMSKeyID:     l.text(keyAWSKMSKeyID),
	}
	if settings.SecretPrefix == "" {
		settings.SecretPrefix = DefaultAWSSecretPrefix
	}
	before := len(l.warnings)
	warn := func(format string, args ...any) {
		l.warnings = append(l.warnings, fmt.Sprintf(format, args...)+"; the page offers no keychain until it is fixed")
	}
	switch {
	case access.Mode != AccessOn:
		warn("%s=aws needs sign-in (OIDC_ISSUER and the settings that go with it): the page exchanges the person's ID token for AWS credentials", keyKeychainDriver)
	case access.SignIn.TokenUse != tokenUseID:
		warn("%s=aws needs %s=%s: AWS takes the person's ID token", keyKeychainDriver, keyTokenUse, tokenUseID)
	}
	if !awsRegion.MatchString(settings.Region) || strings.HasPrefix(settings.Region, "cn-") {
		warn("%s=%q is not a commercial or GovCloud AWS region such as eu-central-1", keyAWSRegion, settings.Region)
	}
	if !awsRoleARN.MatchString(settings.RoleARN) {
		warn("%s=%q is not an IAM role ARN (arn:aws:iam::<account>:role/<name>)", keyAWSRoleARN, settings.RoleARN)
	} else if partition := strings.Split(settings.RoleARN, ":")[1]; partition != awsPartition(settings.Region) {
		warn("%s is in partition %s, %s=%q is not", keyAWSRoleARN, partition, keyAWSRegion, settings.Region)
	}
	if !awsSecretPrefix.MatchString(settings.SecretPrefix) {
		warn("%s=%q may hold only letters, digits and / _ + = . @ - (at most 256)", keyAWSSecretPrefix, settings.SecretPrefix)
	}
	if settings.KMSKeyID != "" && !awsKMSKey.MatchString(settings.KMSKeyID) {
		warn("%s=%q is not a KMS key ID, alias or ARN", keyAWSKMSKeyID, settings.KMSKeyID)
	}
	if len(l.warnings) != before {
		return nil
	}
	return settings
}

// ignoredAWS warns when KEYCHAIN_AWS_* settings are set but KEYCHAIN_DRIVER is not aws: they switch nothing on.
func (l *loader) ignoredAWS() {
	for _, key := range awsKeys {
		if l.text(key) != "" {
			l.warnings = append(l.warnings, fmt.Sprintf("%s is set but %s is not aws; the KEYCHAIN_AWS_* settings are ignored", key, keyKeychainDriver))
			return
		}
	}
}
