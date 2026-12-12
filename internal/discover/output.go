package discover

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/logic-joe-gmbh/inventory-collector/internal/config"
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

// Layout of the directory of the discovery (config.DefaultDiscoveryDir): what
// the commands run and print read lies in a generation gen-<n>/, written anew by
// every discovery; current is a link to it, replaced in one step, so that a run
// never finds it missing. The generation before stays until the next.
//
//	salt                          random, makes the keys stable on this host (0600)
//	current -> gen-<n>            the last discovery
//	gen-<n>/applications.json     key, label, kinds, origin and owner of every found application,
//	                              whether a bound was reached and what became of containers
//	gen-<n>/summary.txt           the numbers of the discovery
//	gen-<n>/<key>/<lockfile>      copies of the lockfiles; run reads these, not the application
const (
	currentDir   = "current"
	currentNew   = "current.new"
	genPrefix    = "gen-"
	listFile     = "applications.json"
	summaryFile  = "summary.txt"
	saltFile     = "salt"
	saltBytes    = 32
	maxListBytes = 1 << 20
	listVersion  = 2
)

var (
	keyPattern    = regexp.MustCompile(`^[0-9a-f]{16}$`)
	kindPattern   = regexp.MustCompile(`^(composer|npm|pnpm)$`)
	genPattern    = regexp.MustCompile(`^gen-[0-9a-f]{16}$`)
	originPattern = regexp.MustCompile(`^(webroot|unit|www|srv|opt|home)$`)
	ownerPattern  = regexp.MustCompile(`^(system|user)$`)
)

// ListPath is the file run and print read, through the link current.
func ListPath(dir string) string { return filepath.Join(dir, currentDir, listFile) }

type listEntry struct {
	Key    string   `json:"key"`
	Label  string   `json:"label"`
	Kind   []string `json:"kind"`
	Origin string   `json:"origin,omitempty"`
	Owner  string   `json:"owner,omitempty"`
}

type list struct {
	Version      int         `json:"version"`
	Applications []listEntry `json:"applications"`
	Limited      bool        `json:"limited,omitempty"`
	Containers   string      `json:"containers,omitempty"`
	// SkippedPersons: home directories of persons with lockfiles not looked into.
	SkippedPersons int `json:"skipped_persons,omitempty"`
	// CopyFailed: lockfiles that were found but could not be copied (changed or gone between
	// the search and the copy); the run reports the discovery as not complete.
	CopyFailed int `json:"copy_failed,omitempty"`
}

// Found is what run and print take from the last discovery.
type Found struct {
	Applications []config.Application
	// Limited: the discovery reached a bound and did not look at every place.
	Limited bool
	// Containers: absent, collected or not_collected (Docker found, no list).
	Containers string
	// Written: when the list was written; zero for an older list.
	Written time.Time
	// SkippedPersons: home directories of persons with lockfiles not looked into.
	SkippedPersons int
	// CopyFailed: lockfiles found but not copied; nothing of them is in the list.
	CopyFailed int
}

// checkDir: the directory exists and only the administrator can change it.
func checkDir(dir string, adminUID uint32) error {
	info, err := fsaccess.OS{}.Stat(dir)
	switch {
	case err != nil:
		return fmt.Errorf("directory of the discovery %s: %w", dir, err)
	case !info.IsDir:
		return fmt.Errorf("directory of the discovery %s: not a directory", dir)
	case info.UID != adminUID || info.Mode.Perm()&0o022 != 0:
		return fmt.Errorf("directory of the discovery %s: must belong to the administrator and not be writable by others", dir)
	}
	return nil
}

// Salt returns the salt of the keys, made once. Without the directory (a dry
// run on a host without the collector) a salt for this one run.
func Salt(dir string, adminUID uint32, create bool) ([]byte, error) {
	path := filepath.Join(dir, saltFile)
	if data, err := fsaccess.ReadLimited(fsaccess.OS{}, path, 1024); err == nil && len(data) == saltBytes {
		return data, nil
	}
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if !create {
		return salt, nil
	}
	if err := checkDir(dir, adminUID); err != nil {
		return nil, err
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, fmt.Errorf("salt of the discovery: %w", err)
	}
	defer file.Close()
	if _, err := file.Write(salt); err != nil {
		return nil, err
	}
	return salt, file.Sync()
}

func writeFile(path string, data []byte) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0o640)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		file.Close()
		return err
	}
	return file.Close()
}

// copyLockfile copies one lockfile: exactly the file the discovery found. The
// directory is opened again along its real path without following a link and
// must still be the directory that was found; the file is opened relative to it,
// without following a link, and must be that file (device and inode) with one
// name.
func copyLockfile(files *fsaccess.Discovery, app Application, kind, to string) error {
	dir, err := files.OpenDirNoFollow(app.DirRoot, app.Dir)
	if err != nil {
		return err
	}
	defer dir.Close()
	info, err := dir.Info()
	if err != nil {
		return err
	}
	if !info.IsDir || info.Dev != app.DirID.Dev || info.Ino != app.DirID.Ino {
		return errors.New("not the directory that was found")
	}
	expected := app.Files[kind]
	source, fileInfo, err := dir.OpenAt(app.Lockfiles[kind])
	if err != nil {
		return err
	}
	defer source.Close()
	if fileInfo.Nlink != 1 {
		return errors.New("a file with more than one name is not copied")
	}
	if fileInfo.Dev != expected.Dev || fileInfo.Ino != expected.Ino {
		return errors.New("not the file that was found")
	}
	data, err := io.ReadAll(io.LimitReader(source, maxLockfileBytes+1))
	if err != nil {
		return err
	}
	if len(data) > maxLockfileBytes || int64(len(data)) > expected.Size+(1<<20) {
		return errors.New("larger than allowed")
	}
	return writeFile(to, data)
}

// withoutPath is the reason of a failed copy without the path it names: the
// journal learns why, not where.
func withoutPath(err error) string {
	var pathErr *fs.PathError
	if errors.As(err, &pathErr) {
		return pathErr.Err.Error()
	}
	return err.Error()
}

// Write puts what was found in place: copies of the lockfiles and the list in a
// new generation, then the link current to it, replaced in one step. An
// application whose lockfiles could not be copied is left out. Nothing of that
// ends silently: every lockfile that could not be copied is counted
// (CopyFailed), the reasons go to the journal, the list says so, and run
// reports the discovery as partial; the
// platform keeps what it knew of the application. It returns the result as
// written.
func Write(files *fsaccess.Discovery, dir string, result Result, adminUID uint32) (Result, error) {
	if err := checkDir(dir, adminUID); err != nil {
		return result, err
	}
	suffix := make([]byte, 8)
	if _, err := rand.Read(suffix); err != nil {
		return result, err
	}
	gen := genPrefix + hex.EncodeToString(suffix)
	next := filepath.Join(dir, gen)
	if err := os.Mkdir(next, 0o750); err != nil {
		return result, err
	}
	written := result
	written.Applications = nil
	written.CopyFailed, written.CopyErrors = 0, nil
	entries := []listEntry{}
	for _, app := range result.Applications {
		target := filepath.Join(next, app.Key)
		if err := os.Mkdir(target, 0o750); err != nil {
			return result, err
		}
		var kinds []string
		copied := map[string]string{}
		for _, kind := range app.Kind {
			name := config.LockfileNames[kind]
			if err := copyLockfile(files, app, kind, filepath.Join(target, name)); err != nil {
				written.CopyFailed++
				written.CopyErrors = append(written.CopyErrors, kind+" of "+app.Label+": "+withoutPath(err))
				continue
			}
			kinds = append(kinds, kind)
			copied[kind] = filepath.Join(dir, currentDir, app.Key, name)
		}
		if len(kinds) == 0 {
			continue
		}
		app.Kind, app.Lockfiles = kinds, copied
		written.Applications = append(written.Applications, app)
		entries = append(entries, listEntry{Key: app.Key, Label: app.Label, Kind: kinds, Origin: app.Origin, Owner: app.Owner})
	}
	data, err := json.MarshalIndent(list{
		Version: listVersion, Applications: entries, Limited: result.Limited, Containers: result.Containers,
		SkippedPersons: result.SkippedPersons, CopyFailed: written.CopyFailed,
	}, "", "  ")
	if err != nil {
		return result, err
	}
	if err := writeFile(filepath.Join(next, listFile), append(data, '\n')); err != nil {
		return result, err
	}
	if err := writeFile(filepath.Join(next, summaryFile), []byte(Summary(written))); err != nil {
		return result, err
	}
	current := filepath.Join(dir, currentDir)
	before, _ := fsaccess.OS{}.Readlink(current)
	// An older layout kept current/ as a directory: it becomes a generation of its own.
	if info, err := (fsaccess.OS{}).Stat(current); err == nil && info.IsDir {
		before = genPrefix + "0000000000000000"
		if err := os.Rename(current, filepath.Join(dir, before)); err != nil {
			return result, err
		}
	}
	link := filepath.Join(dir, currentNew)
	if err := os.Remove(link); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return result, err
	}
	if err := os.Symlink(gen, link); err != nil {
		return result, err
	}
	if err := os.Rename(link, current); err != nil {
		return result, err
	}
	// The generation before stays (a run may still read it), older ones go, and
	// so does what an older layout left.
	names, err := fsaccess.OS{}.ReadDir(dir)
	if err != nil {
		return written, err
	}
	for _, name := range names {
		stale := (strings.HasPrefix(name, genPrefix) && name != gen && name != before) || name == "next" || name == "previous"
		if stale {
			if err := os.RemoveAll(filepath.Join(dir, name)); err != nil {
				return written, err
			}
		}
	}
	return written, nil
}

// Current returns the list of the last discovery and the generation it lies in,
// read once through the link: what a run reads all comes from one discovery.
// An older layout (current/ a directory) is read as it is.
func Current(dir string) (listPath, genDir string) {
	current := filepath.Join(dir, currentDir)
	target, err := fsaccess.OS{}.Readlink(current)
	if err != nil || !genPattern.MatchString(target) {
		return ListPath(dir), current
	}
	gen := filepath.Join(dir, target)
	return filepath.Join(gen, listFile), gen
}

// Load reads the list of the last discovery for run and print (from Current).
// Without a list there is nothing found: an empty result and no error. The
// list must belong to the administrator like the configuration; what does not
// fit its form is refused as a whole.
func Load(files fsaccess.FS, path, genDir string, adminUID uint32) (Found, error) {
	info, err := files.Stat(path)
	if errors.Is(err, fs.ErrNotExist) {
		return Found{}, nil
	}
	file, err := fsaccess.OpenAdminFile(files, path, adminUID)
	if err != nil {
		return Found{}, err
	}
	defer file.Close()
	data, err := io.ReadAll(io.LimitReader(file, maxListBytes+1))
	if err != nil || len(data) > maxListBytes {
		return Found{}, errors.New("the list of found applications cannot be read")
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var found list
	invalid := errors.New("the list of found applications is not valid")
	if err := decoder.Decode(&found); err != nil || (found.Version != 1 && found.Version != listVersion) || len(found.Applications) > maxApplications {
		return Found{}, invalid
	}
	switch found.Containers {
	case "", ContainersAbsent, ContainersCollected, ContainersNotCollected:
	default:
		return Found{}, invalid
	}
	if found.SkippedPersons < 0 || found.SkippedPersons > maxListed || found.CopyFailed < 0 || found.CopyFailed > maxListed {
		return Found{}, invalid
	}
	result := Found{
		Limited: found.Limited, Containers: found.Containers, Written: info.ModTime,
		SkippedPersons: found.SkippedPersons, CopyFailed: found.CopyFailed,
	}
	seen := map[string]bool{}
	for _, entry := range found.Applications {
		if !keyPattern.MatchString(entry.Key) || seen[entry.Key] || !labelPattern.MatchString(entry.Label) && !strings.HasPrefix(entry.Label, "app-") {
			return Found{}, invalid
		}
		if entry.Origin != "" && !originPattern.MatchString(entry.Origin) || entry.Owner != "" && !ownerPattern.MatchString(entry.Owner) {
			return Found{}, invalid
		}
		seen[entry.Key] = true
		kinds := map[string]bool{}
		for _, kind := range entry.Kind {
			if !kindPattern.MatchString(kind) || kinds[kind] {
				return Found{}, invalid
			}
			kinds[kind] = true
		}
		if len(kinds) == 0 || kinds["npm"] && kinds["pnpm"] {
			return Found{}, invalid
		}
		sorted := append([]string(nil), entry.Kind...)
		sort.Strings(sorted)
		result.Applications = append(result.Applications, config.Application{
			Service: entry.Key, Kind: sorted, Path: filepath.Join(genDir, entry.Key),
			Key: entry.Key, Label: entry.Label, Discovered: true, Origin: entry.Origin, Owner: entry.Owner,
		})
	}
	return result, nil
}

// Summary: the numbers of a discovery, one per line (`name=value`), for the
// installation script and the journal. No path, no content.
func Summary(result Result) string {
	byKind := map[string]int{}
	for _, app := range result.Applications {
		for _, kind := range app.Kind {
			byKind[kind]++
		}
	}
	var kinds []string
	for kind, count := range byKind {
		kinds = append(kinds, kind+":"+strconv.Itoa(count))
	}
	sort.Strings(kinds)
	var labels []string
	for _, app := range result.Applications {
		labels = append(labels, app.Label)
	}
	lines := []string{
		"applications=" + strconv.Itoa(len(result.Applications)),
		"labels=" + strings.Join(labels, ","),
		"kinds=" + strings.Join(kinds, ","),
		"packages=" + strconv.Itoa(result.Packages),
		"runtimes=" + strings.Join(result.Runtimes, ","),
		"containers=" + result.Containers,
		"limited=" + strconv.FormatBool(result.Limited),
		"skipped_persons=" + strconv.Itoa(result.SkippedPersons),
		"copy_failed=" + strconv.Itoa(result.CopyFailed),
	}
	return strings.Join(lines, "\n") + "\n"
}
