package hostagent

import (
	"bufio"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Backup list (#188) and appliance read-only mode.

const (
	maxBackups      = 100
	maxSealedHeader = 8 << 10
)

// Appliances that run the containers themselves. On these the agent refuses
// every write: the appliance's own UI owns start, stop and updates.
var appliances = map[string]bool{"truenas": true}

// Backup is one archive in the install's backups folder.
type Backup struct {
	Name     string    `json:"name"`
	Size     int64     `json:"size"`
	Modified time.Time `json:"modified"`
}

// SealedBackup is an encrypted archive. Its header is readable by anyone who
// can read the file, and WrappedKey opens only with the private backup key,
// which is not on this host.
type SealedBackup struct {
	Backup
	Expires    time.Time `json:"expires"`
	KeyID      string    `json:"key_id"`
	WrappedKey string    `json:"wrapped_key"`
}

const sealedMagic = "CONCORD-BACKUP-1\n"

var (
	wrappedKeyPattern = regexp.MustCompile(`^[A-Za-z0-9+/]+={0,2}$`)
	keyIDPattern      = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// readSealed fills in an encrypted archive's header fields. The values are a
// claim until restore checks them against the archive key. O_NOFOLLOW is not
// needed: only root can change this folder.
func readSealed(path string, b Backup) (SealedBackup, bool) {
	f, err := os.Open(path) //nolint:gosec // the name matched archivePattern in a root-only folder
	if err != nil {
		return SealedBackup{}, false
	}
	defer func() { _ = f.Close() }()
	head := bufio.NewReaderSize(io.LimitReader(f, maxSealedHeader), maxSealedHeader)
	magic, err := head.ReadString('\n')
	if err != nil || magic != sealedMagic {
		return SealedBackup{}, false
	}
	line, err := head.ReadBytes('\n')
	var doc struct {
		Captured   time.Time `json:"captured_at"`
		KeyID      string    `json:"key_id"`
		Expires    time.Time `json:"expires_at"`
		WrappedKey string    `json:"wrapped_key"`
	}
	if err != nil || json.Unmarshal(line, &doc) != nil || doc.Captured.IsZero() || doc.Expires.IsZero() ||
		!keyIDPattern.MatchString(doc.KeyID) || !wrappedKeyPattern.MatchString(doc.WrappedKey) {
		return SealedBackup{}, false
	}
	b.Modified = doc.Captured.UTC() // a copied file has a new file time; the console shows the age of the data
	return SealedBackup{Backup: b, Expires: doc.Expires.UTC(), KeyID: doc.KeyID, WrappedKey: doc.WrappedKey}, true
}

// SetManagedBy marks the host as run by appliance, which turns writes off.
// It reports false, and changes nothing, for an appliance it does not know.
func (s *Server) SetManagedBy(appliance string) bool {
	if !appliances[appliance] {
		return false
	}
	s.managedBy = appliance
	s.writes = nil
	return true
}

// writePath reports whether path is one of the write-side endpoints, which
// an appliance-managed host refuses as a whole.
func writePath(path string) bool {
	return strings.HasPrefix(path, "/v1/actions/") || path == "/v1/jobs" ||
		strings.HasPrefix(path, "/v1/jobs/") || path == "/v1/backups"
}

func (s *Server) refuseManaged(w http.ResponseWriter) {
	w.Header().Set(contentType, "application/json")
	w.WriteHeader(http.StatusConflict)
	writeJSON(w, map[string]string{"error": "appliance_managed", "appliance": s.managedBy})
}

// handleBackups serves GET /v1/backups: the archives restore accepts,
// newest first.
func (s *Server) handleBackups(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		refuse(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	list, sealed, no := s.writes.backupList()
	if no != nil {
		refuse(w, no.code, no.reason)
		return
	}
	// Encrypted archives have their own field: a console from an older release
	// rejects a whole list that holds a name it does not know.
	writeJSON(w, map[string]any{"backups": list, "sealed": sealed})
}

// backupList reads the backups folder. A folder that does not exist yet is
// an empty list; one root does not own is refused, as restore refuses it.
func (j *jobs) backupList() ([]Backup, []SealedBackup, *refusal) {
	st, err := os.Lstat(j.backups)
	if os.IsNotExist(err) {
		return []Backup{}, []SealedBackup{}, nil
	}
	if err != nil || !st.IsDir() || trustedEntry(j.backups) != nil {
		return nil, nil, &refusal{http.StatusConflict, "untrusted_backups"}
	}
	entries, err := os.ReadDir(j.backups)
	if err != nil {
		return nil, nil, &refusal{http.StatusServiceUnavailable, "backups_unavailable"}
	}
	list, sealed := []Backup{}, []SealedBackup{}
	for _, e := range entries {
		if !archivePattern.MatchString(e.Name()) || !e.Type().IsRegular() {
			continue
		}
		path := filepath.Join(j.backups, e.Name())
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		b := Backup{Name: e.Name(), Size: info.Size(), Modified: info.ModTime().UTC()}
		if !strings.HasSuffix(b.Name, sealedSuffix) {
			list = append(list, b)
		} else if s, ok := readSealed(path, b); ok && time.Now().Before(s.Expires) {
			sealed = append(sealed, s)
		}
	}
	// The name carries the UTC time it was taken, so it sorts by age.
	sort.Slice(list, func(a, b int) bool { return list[a].Name > list[b].Name })
	sort.Slice(sealed, func(a, b int) bool { return sealed[a].Name > sealed[b].Name })
	return list[:min(len(list), maxBackups)], sealed[:min(len(sealed), maxBackups)], nil
}
