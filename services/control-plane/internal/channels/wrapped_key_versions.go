package channels

import (
	"errors"
	"net/http"

	"github.com/Concord-Voice/Self-Hosted/services/control-plane/internal/middleware"
	"github.com/Concord-Voice/Self-Hosted/services/control-plane/pkg/clientversion"
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

// DesktopWrappedKeyVersionsFloor is the oldest Desktop release the wrap routes
// serve. It must equal the first Desktop release that sends a complete
// wrapped_key_versions map on every wrap route: an older Desktop is answered
// with the CLIENT_VERSION_TOO_OLD 403, which opens its update prompt, instead
// of the 400 every incomplete map gets. It is a constant, not configuration:
// an operator cannot act on it, and CLIENT_MIN_VERSION already raises the
// floor of every route.
//
// A bump also changes: the four 403 descriptions in docs/api/openapi.yaml that
// name "the built-in floor of the wrapped-key routes" (POST /channels,
// POST /channels/{id}/keys, POST /dm/conversations/{id}/rotate-key and
// POST /e2ee/keys/{context_id}); the CHANGELOG.md entry that names the Desktop
// release below it; and the below-floor versions in
// TestRequireDesktopWrappedKeyVersionsFloor and TestWrapRoutes_DesktopFloor.
const DesktopWrappedKeyVersionsFloor = "0.4.4"

const (
	wrappedKeyVersionsCode          = "wrapped_key_versions_invalid"
	errMsgWrappedKeyVersionsInvalid = "Wrapped key versions must match wrapped keys"
	errMsgDuplicateWrappedRecipient = "Duplicate wrapped-key recipient"

	// The reasons a wrapped_key_versions map is refused, in the order the
	// validator checks them.
	wrappedKeyVersionsInvalidRecipient = "invalid_recipient"
	wrappedKeyVersionsNonpositive      = "nonpositive"
	wrappedKeyVersionsMissing          = "missing"
	wrappedKeyVersionsExtra            = "extra"
)

// errWrappedKeyVersionsInvalid is what every wrappedKeyVersionsError Is.
var errWrappedKeyVersionsInvalid = errors.New("wrapped_key_versions does not match wrapped_keys")

// wrappedKeyVersionsError names why a request's wrapped_key_versions map was
// refused; it Is errWrappedKeyVersionsInvalid.
type wrappedKeyVersionsError struct{ reason string }

func (e *wrappedKeyVersionsError) Error() string {
	return errWrappedKeyVersionsInvalid.Error() + ": " + e.reason
}

func (e *wrappedKeyVersionsError) Is(target error) bool {
	return target == errWrappedKeyVersionsInvalid
}

// wrappedKeyVersionsErrorResponse is the 400 body of a refused
// wrapped_key_versions map.
type wrappedKeyVersionsErrorResponse struct {
	Error  string `json:"error"`
	Code   string `json:"code"`
	Reason string `json:"reason"`
}

// validateWrappedKeyVersions is the one check every wrap route runs on its
// request maps before anything else reads them. It does no I/O. The
// wrapped_key_versions map must name exactly the wrapped_keys recipients,
// compared on canonical UUID spelling, each at version 1 or higher: the
// recipient-freshness guard downstream compares every wrap against the
// recipient's current public key, and a wrap without a version would skip it.
//
// The checks run in a fixed order, so a request with several faults always
// gets the same answer: a recipient id that is not a UUID, in either map
// (invalid_recipient); two spellings of one recipient inside one map
// (errDuplicateWrappedRecipient); a version below 1 (nonpositive); a wrap with
// no version (missing, which covers an absent or partial map); a version with
// no wrap (extra). It returns the canonical maps the route passes on.
func validateWrappedKeyVersions(wrappedKeys map[string]string, versions map[string]int) (map[string]string, map[string]int, error) {
	if !recipientIDsParse(wrappedKeys) || !recipientIDsParse(versions) {
		return nil, nil, &wrappedKeyVersionsError{reason: wrappedKeyVersionsInvalidRecipient}
	}
	keys, canonicalVersions, err := canonicalizeWrappedKeyMaps(wrappedKeys, versions)
	if err != nil {
		return nil, nil, err
	}
	for _, version := range canonicalVersions {
		if version < 1 {
			return nil, nil, &wrappedKeyVersionsError{reason: wrappedKeyVersionsNonpositive}
		}
	}
	for recipientID := range keys {
		if _, ok := canonicalVersions[recipientID]; !ok {
			return nil, nil, &wrappedKeyVersionsError{reason: wrappedKeyVersionsMissing}
		}
	}
	for recipientID := range canonicalVersions {
		if _, ok := keys[recipientID]; !ok {
			return nil, nil, &wrappedKeyVersionsError{reason: wrappedKeyVersionsExtra}
		}
	}
	return keys, canonicalVersions, nil
}

func recipientIDsParse[V any](recipients map[string]V) bool {
	for recipientID := range recipients {
		if _, err := uuid.Parse(recipientID); err != nil {
			return false
		}
	}
	return true
}

// admitWrappedKeyMaps runs validateWrappedKeyVersions for a wrap route. A
// refusal answers the route's 400 and returns ok=false before the route
// spends any budget, takes any lock or writes anything. On success it returns
// the canonical maps, which the route uses in place of the request's.
func (h *Handler) admitWrappedKeyMaps(c *gin.Context, wrappedKeys map[string]string, versions map[string]int) (map[string]string, map[string]int, bool) {
	keys, canonicalVersions, err := validateWrappedKeyVersions(wrappedKeys, versions)
	if err != nil {
		status, body, known := wrappedKeyVersionsResponse(err)
		if !known {
			status, body = http.StatusBadRequest, gin.H{"error": errMsgInvalidRequestBody}
		}
		c.JSON(status, body)
		return nil, nil, false
	}
	if h.afterWrappedKeyMapsAdmitted != nil {
		h.afterWrappedKeyMapsAdmitted()
	}
	return keys, canonicalVersions, true
}

// wrappedKeyVersionsResponse maps a refusal of the request's wrap maps to its
// 400 body. An alias collision keeps its own body. known=false means err is
// neither.
func wrappedKeyVersionsResponse(err error) (int, any, bool) {
	if errors.Is(err, errDuplicateWrappedRecipient) {
		return http.StatusBadRequest, gin.H{"error": errMsgDuplicateWrappedRecipient}, true
	}
	var invalid *wrappedKeyVersionsError
	if errors.As(err, &invalid) {
		return http.StatusBadRequest, wrappedKeyVersionsErrorResponse{
			Error:  errMsgWrappedKeyVersionsInvalid,
			Code:   wrappedKeyVersionsCode,
			Reason: invalid.reason,
		}, true
	}
	return 0, nil, false
}

// RequireDesktopWrappedKeyVersionsFloor refuses a Desktop request on a wrap
// route whose declared version is below DesktopWrappedKeyVersionsFloor. The
// refusal is middleware.EnforceClientVersion's, so its 403 body is the one
// CLIENT_MIN_VERSION gives, and the Desktop client opens its update prompt.
func RequireDesktopWrappedKeyVersionsFloor() gin.HandlerFunc {
	return requireDesktopClientFloor(DesktopWrappedKeyVersionsFloor)
}

// requireDesktopClientFloor applies floor to a request that identifies as
// Desktop: no platform header and a version header that parses. Every other
// request passes, because the floor only routes an old Desktop to its update
// prompt; the strict 400 still refuses an incomplete map whatever the headers
// say. A request without a version header is not an identifiable Desktop (a
// script, an API client), and an unknown platform has already been refused by
// the client-version gate on the authenticated group.
func requireDesktopClientFloor(floor string) gin.HandlerFunc {
	minimums := middleware.ClientMinimums{Desktop: floor}
	return func(c *gin.Context) {
		supplied := c.GetHeader(middleware.ClientVersionHeader)
		if c.GetHeader(middleware.ClientPlatformHeader) != "" || supplied == "" {
			c.Next()
			return
		}
		if _, err := clientversion.ParseClient(supplied); err != nil {
			c.Next()
			return
		}
		if !middleware.EnforceClientVersion(c, minimums, "", supplied) {
			return
		}
		c.Next()
	}
}
