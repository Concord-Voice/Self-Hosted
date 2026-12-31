package config

import (
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/url"
	"strconv"
	"strings"
)

// PhoneMFARoute is a delivery option an operator has enabled for Twilio Verify.
// Text asks Verify for SMS, which may be upgraded to RCS by Verify.
type PhoneMFARoute string

const (
	// PhoneMFARouteText asks Verify for SMS; Verify may deliver RCS as a provider fallback.
	PhoneMFARouteText PhoneMFARoute = "text"
	// PhoneMFARouteWhatsApp asks Verify for WhatsApp delivery.
	PhoneMFARouteWhatsApp PhoneMFARoute = "whatsapp"
)

// PhoneMFAConfig contains the immutable provider and consent settings read at
// process start. It remains zero-valued and inert unless explicitly enabled.
type PhoneMFAConfig struct {
	Enabled              bool
	APIKeySID            string
	APIKeySecret         string // #nosec G101 -- loaded from the environment and redacted by String.
	ServiceSID           string
	DestinationHMACKey   string // #nosec G101 -- secret used only for durable destination lookup.
	ConsentVersion       string
	ConsentRetentionDays int
	TermsURL             string
	PrivacyURL           string
	MobilePolicyURL      string
	Routes               []PhoneMFARoute
	// USNumbersOnly refuses enrollment of a number outside the United States.
	USNumbersOnly bool
}

// validatePhoneMFADestinationKeyIndependence keeps a compromise of the
// destination lookup key from also disclosing an MFA at-rest key. It applies
// only to an enabled phone-MFA deployment; disabled installations retain their
// inert configuration behavior.
func (c *Config) validatePhoneMFADestinationKeyIndependence() error {
	return validatePhoneMFADestinationKeyIndependence(c.PhoneMFA, c.MFAEncryptionKey, c.MFAEncryptionKeysRetired)
}

func validatePhoneMFADestinationKeyIndependence(phone PhoneMFAConfig, active, retired string) error {
	if !phone.Enabled {
		return nil
	}
	candidates := [][]byte{[]byte(phone.DestinationHMACKey)}
	if decoded, err := hex.DecodeString(phone.DestinationHMACKey); err == nil && len(decoded) == 32 {
		candidates = append(candidates, decoded)
	}
	for _, encoded := range append([]string{active}, retiredMFAEncryptionKeys(retired)...) {
		root, err := hex.DecodeString(encoded)
		if err != nil || len(root) != 32 {
			continue
		}
		for _, candidate := range candidates {
			if subtle.ConstantTimeCompare(candidate, root) == 1 {
				return fmt.Errorf("PHONE_MFA_DESTINATION_HMAC_KEY must differ from MFA_ENCRYPTION_KEY and MFA_ENCRYPTION_KEYS_RETIRED")
			}
		}
	}
	return nil
}

// LoadPhoneMFAValidationConfig validates only the environment inputs that
// control phone MFA. It deliberately avoids dotenv files, unrelated server
// configuration, storage, and network initialization so deployment admission
// can reject an invalid candidate before it touches durable phone state.
func LoadPhoneMFAValidationConfig(lookup func(string) (string, bool), requireEnabled bool) (PhoneMFAConfig, error) {
	phone, err := LoadPhoneMFAConfig(lookup)
	if err != nil {
		return PhoneMFAConfig{}, err
	}
	if !phone.Enabled {
		if requireEnabled {
			return PhoneMFAConfig{}, fmt.Errorf("PHONE_MFA_ENABLED must be true")
		}
		return phone, nil
	}
	active, _ := lookup("MFA_ENCRYPTION_KEY")
	retired, _ := lookup("MFA_ENCRYPTION_KEYS_RETIRED")
	if err := validatePhoneMFADestinationKeyIndependence(phone, active, retired); err != nil {
		return PhoneMFAConfig{}, err
	}
	return phone, nil
}

// retiredMFAEncryptionKeys extracts only key material from the established
// version:key list. Invalid entries remain the keyring parser's responsibility.
func retiredMFAEncryptionKeys(raw string) []string {
	entries := strings.Split(raw, ",")
	keys := make([]string, 0, len(entries))
	for _, entry := range entries {
		_, key, found := strings.Cut(strings.TrimSpace(entry), ":")
		if found {
			keys = append(keys, key)
		}
	}
	return keys
}

// Available reports whether startup accepted a complete phone-MFA configuration.
func (c PhoneMFAConfig) Available() bool {
	return c.Enabled
}

// PublicRoutes returns a copy so callers cannot mutate process configuration.
func (c PhoneMFAConfig) PublicRoutes() []PhoneMFARoute {
	return append([]PhoneMFARoute(nil), c.Routes...)
}

// String redacts all provider and lookup credentials.
func (c PhoneMFAConfig) String() string {
	return fmt.Sprintf("PhoneMFAConfig{Enabled:%t APIKeySID:[REDACTED %d bytes] APIKeySecret:[REDACTED %d bytes] ServiceSID:[REDACTED %d bytes] DestinationHMACKey:[REDACTED %d bytes] ConsentVersion:%q ConsentRetentionDays:%d TermsURL:%q PrivacyURL:%q MobilePolicyURL:%q Routes:%q USNumbersOnly:%t}",
		c.Enabled, len(c.APIKeySID), len(c.APIKeySecret), len(c.ServiceSID), len(c.DestinationHMACKey), c.ConsentVersion, c.ConsentRetentionDays, c.TermsURL, c.PrivacyURL, c.MobilePolicyURL, c.Routes, c.USNumbersOnly)
}

// LoadPhoneMFAConfig reads the dormant-by-default Twilio Verify settings.
// Every enabled deployment must provide one coherent configuration; disabled
// deployments intentionally need none of the provider credentials.
func LoadPhoneMFAConfig(lookup func(string) (string, bool)) (PhoneMFAConfig, error) {
	rawEnabled, present := lookup("PHONE_MFA_ENABLED")
	if !present || rawEnabled == "" || rawEnabled == "false" {
		return PhoneMFAConfig{}, nil
	}
	if rawEnabled != "true" {
		return PhoneMFAConfig{}, fmt.Errorf("PHONE_MFA_ENABLED must be true or false")
	}

	read := func(name string) string {
		value, _ := lookup(name)
		return strings.TrimSpace(value)
	}
	cfg := PhoneMFAConfig{
		Enabled:            true,
		APIKeySID:          read("TWILIO_VERIFY_API_KEY_SID"),
		APIKeySecret:       read("TWILIO_VERIFY_API_KEY_SECRET"),
		ServiceSID:         read("TWILIO_VERIFY_SERVICE_SID"),
		DestinationHMACKey: read("PHONE_MFA_DESTINATION_HMAC_KEY"),
		ConsentVersion:     read("PHONE_MFA_CONSENT_VERSION"),
		TermsURL:           read("PHONE_MFA_TERMS_URL"),
		PrivacyURL:         read("PHONE_MFA_PRIVACY_URL"),
		MobilePolicyURL:    read("PHONE_MFA_MOBILE_POLICY_URL"),
	}
	if cfg.MobilePolicyURL == "" {
		cfg.MobilePolicyURL = "https://concordvoice.com/mobile-terms"
	}

	missing := make([]string, 0, 8)
	for _, value := range []struct {
		name  string
		value string
	}{
		{"TWILIO_VERIFY_API_KEY_SID", cfg.APIKeySID},
		{"TWILIO_VERIFY_API_KEY_SECRET", cfg.APIKeySecret},
		{"TWILIO_VERIFY_SERVICE_SID", cfg.ServiceSID},
		{"PHONE_MFA_DESTINATION_HMAC_KEY", cfg.DestinationHMACKey},
		{"PHONE_MFA_CONSENT_VERSION", cfg.ConsentVersion},
		{"PHONE_MFA_TERMS_URL", cfg.TermsURL},
		{"PHONE_MFA_PRIVACY_URL", cfg.PrivacyURL},
		{"PHONE_MFA_ROUTES", read("PHONE_MFA_ROUTES")},
	} {
		if value.value == "" {
			missing = append(missing, value.name)
		}
	}
	if len(missing) > 0 {
		return PhoneMFAConfig{}, fmt.Errorf("PHONE_MFA_ENABLED=true but %s unset", strings.Join(missing, ", "))
	}
	if err := validatePhoneMFAIdentifier("TWILIO_VERIFY_API_KEY_SID", cfg.APIKeySID, "SK"); err != nil {
		return PhoneMFAConfig{}, err
	}
	if err := validatePhoneMFAIdentifier("TWILIO_VERIFY_SERVICE_SID", cfg.ServiceSID, "VA"); err != nil {
		return PhoneMFAConfig{}, err
	}
	if len(cfg.DestinationHMACKey) < 32 {
		return PhoneMFAConfig{}, fmt.Errorf("PHONE_MFA_DESTINATION_HMAC_KEY must be at least 32 bytes")
	}
	if err := validatePublicHTTPSURL("PHONE_MFA_TERMS_URL", cfg.TermsURL); err != nil {
		return PhoneMFAConfig{}, err
	}
	if err := validatePublicHTTPSURL("PHONE_MFA_PRIVACY_URL", cfg.PrivacyURL); err != nil {
		return PhoneMFAConfig{}, err
	}
	if err := validatePublicHTTPSURL("PHONE_MFA_MOBILE_POLICY_URL", cfg.MobilePolicyURL); err != nil {
		return PhoneMFAConfig{}, err
	}
	retention, err := parsePhoneMFAConsentRetentionDays(read("PHONE_MFA_CONSENT_RETENTION_DAYS"))
	if err != nil {
		return PhoneMFAConfig{}, err
	}
	cfg.ConsentRetentionDays = retention

	routes, err := parsePhoneMFARoutes(read("PHONE_MFA_ROUTES"))
	if err != nil {
		return PhoneMFAConfig{}, err
	}
	cfg.Routes = routes

	switch read("PHONE_MFA_US_NUMBERS_ONLY") {
	case "", "false":
	case "true":
		cfg.USNumbersOnly = true
	default:
		return PhoneMFAConfig{}, fmt.Errorf("PHONE_MFA_US_NUMBERS_ONLY must be true or false")
	}
	return cfg, nil
}

func validatePhoneMFAIdentifier(name, value, prefix string) error {
	if len(value) != 34 || !strings.HasPrefix(value, prefix) {
		return fmt.Errorf("%s must be a %s SID", name, prefix)
	}
	for _, character := range value[len(prefix):] {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') && (character < 'A' || character > 'F') {
			return fmt.Errorf("%s must be a %s SID", name, prefix)
		}
	}
	return nil
}

func validatePublicHTTPSURL(name, raw string) error {
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return fmt.Errorf("%s must be an absolute HTTPS URL without credentials or fragment", name)
	}
	return nil
}

func parsePhoneMFAConsentRetentionDays(raw string) (int, error) {
	if raw == "" {
		return 30, nil
	}
	days, err := strconv.Atoi(raw)
	if err != nil || days < 1 || days > 3650 {
		return 0, fmt.Errorf("PHONE_MFA_CONSENT_RETENTION_DAYS must be an integer from 1 through 3650")
	}
	return days, nil
}

func parsePhoneMFARoutes(raw string) ([]PhoneMFARoute, error) {
	seen := make(map[PhoneMFARoute]bool)
	routes := make([]PhoneMFARoute, 0, 2)
	for _, part := range strings.Split(raw, ",") {
		route := PhoneMFARoute(strings.ToLower(strings.TrimSpace(part)))
		if route == "" || seen[route] {
			return nil, fmt.Errorf("PHONE_MFA_ROUTES must list each supported route once")
		}
		switch route {
		case PhoneMFARouteText, PhoneMFARouteWhatsApp:
		default:
			return nil, fmt.Errorf("PHONE_MFA_ROUTES supports only text and whatsapp")
		}
		seen[route] = true
		routes = append(routes, route)
	}
	if len(routes) == 0 {
		return nil, fmt.Errorf("PHONE_MFA_ROUTES must list at least one route")
	}
	return routes, nil
}
