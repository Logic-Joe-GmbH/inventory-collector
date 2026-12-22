// Package config reads the one file that tells the collector what to do. The
// file names every path the collector may open; nothing is searched for.
package config

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
)

const (
	DefaultPath      = "/etc/inventory-collector/config.json"
	DefaultStateFile = "/var/lib/inventory-collector/state.json"
	DefaultLogFile   = "/var/log/inventory-collector/collector.log"
	// DefaultDiscoveryDir holds what the command discover found.
	DefaultDiscoveryDir = "/var/lib/inventory-collector-discovery"
	maxDiscoveryExclude = 64
	// MaxContentDirs bounds the entries of cms_content_dirs.
	MaxContentDirs = 64

	maxConfigBytes  = 256 << 10
	maxApplications = 64
	maxRules        = 64
	maxSyftTargets  = 16

	// DefaultContainerListMaxAgeHours: the administrator's timer writes the list
	// daily; after a day and a half without a new one it is stale.
	DefaultContainerListMaxAgeHours = 36

	// DefaultMaxBodyBytes bounds a request; HardMaxBodyBytes is the limit of the
	// importer of the platform and cannot be raised by the configuration.
	DefaultMaxBodyBytes = 16 << 20
	HardMaxBodyBytes    = 50 << 20
)

// Environments are the values of systems.environment.
var Environments = []string{"production", "staging", "qa", "development"}

// LockfileNames maps the kind of an application to the one file that is read for it.
var LockfileNames = map[string]string{
	"composer": "composer.lock",
	"npm":      "package-lock.json",
	"pnpm":     "pnpm-lock.yaml",
}

type Application struct {
	// Service is the name of the application on this host.
	Service     string   `json:"service"`
	Environment string   `json:"environment"`
	Kind        []string `json:"kind"`
	// Path is the directory that holds the lockfiles.
	Path string `json:"path"`
	// System is the identifier of the system in the platform the application belongs to.
	System string `json:"system"`

	// Set for an application the command discover found, never by the file: it has
	// no system; the platform assigns it by its key.
	Key        string `json:"-"`
	Label      string `json:"-"`
	Discovered bool   `json:"-"`
	// Origin (webroot, unit, www, srv, opt, home) and Owner (system, user): where
	// it was found, coarse, so that who assigns it sees where it comes from.
	Origin string `json:"-"`
	Owner  string `json:"-"`
	// CMSAware: the application comes from a list that reports CMS (version 3 and later).
	// CMS: the systems with an installation in it; CMSFile: the file with their extensions,
	// written by the discovery.
	CMSAware bool     `json:"-"`
	CMS      []string `json:"-"`
	CMSFile  string   `json:"-"`
}

// Lockfiles returns the files read for the application, by kind.
func (a Application) Lockfiles() map[string]string {
	files := map[string]string{}
	for _, kind := range a.Kind {
		files[kind] = filepath.Join(a.Path, LockfileNames[kind])
	}
	return files
}

// ProductRule finds the version of a third-party product: one file, one pattern.
type ProductRule struct {
	Name    string `json:"name"`
	File    string `json:"file"`
	Pattern string `json:"pattern"`
	// CPEVendor and CPEProduct are optional and give the component a CPE.
	CPEVendor  string `json:"cpe_vendor,omitempty"`
	CPEProduct string `json:"cpe_product,omitempty"`

	Regexp *regexp.Regexp `json:"-"`
}

type SyftTarget struct {
	Path string `json:"path"`
	// Service attaches the findings to a configured application; empty: to the host.
	Service string `json:"service,omitempty"`
}

// Syft is the entry for a separate detection program that versions before 0.5.0 ran. It is
// still read and checked as then, so that a configuration stays valid, but nothing runs for
// it: each directory is reported as an unsupported target.
type Syft struct {
	Path    string       `json:"path"`
	SHA256  string       `json:"sha256"`
	Targets []SyftTarget `json:"targets"`
}

type Config struct {
	// nil selects the defaults. An explicit empty list must survive serialization.
	Collect []string `json:"collect,omitzero"`
	NoNames bool     `json:"no_names,omitempty"`

	PlatformURL string `json:"platform_url"`
	TokenFile   string `json:"token_file"`
	HostLabel   string `json:"host_label"`
	CAFile      string `json:"ca_file,omitempty"`
	StateFile   string `json:"state_file,omitempty"`
	LogFile     string `json:"log_file,omitempty"`
	// MaxBodyBytes bounds the request body.
	MaxBodyBytes int64 `json:"max_body_bytes,omitempty"`

	Applications  []Application `json:"applications,omitempty"`
	ProductRules  []ProductRule `json:"product_rules,omitempty"`
	ContainerList string        `json:"container_list,omitempty"`
	// ContainerListMaxAgeHours: an older list counts as stale. Default 36.
	ContainerListMaxAgeHours int `json:"container_list_max_age_hours,omitempty"`
	// ContainersKeepRegistry sends the registry host of an image; off by default.
	ContainersKeepRegistry bool  `json:"containers_keep_registry,omitempty"`
	Syft                   *Syft `json:"syft,omitempty"`

	// The discovery of applications. DiscoveryDir: where its
	// results lie (default DefaultDiscoveryDir). DiscoveryOff: no discovery, and
	// run reads no found applications. DiscoveryExclude: directories it does not
	// look into. DiscoveryInclude: home directories of persons it looks into all
	// the same (a deploy user). DiscoveryNoLabels: found applications
	// are named by their key, not by their directory.
	DiscoveryDir      string   `json:"discovery_dir,omitempty"`
	DiscoveryOff      bool     `json:"discovery_off,omitempty"`
	DiscoveryExclude  []string `json:"discovery_exclude,omitempty"`
	DiscoveryInclude  []string `json:"discovery_include,omitempty"`
	DiscoveryNoLabels bool     `json:"discovery_no_labels,omitempty"`
	// DiscoveryCMSOff: the discovery reads no CMS (WordPress, Shopware); the run reports the
	// extensions of a core it knows from a lockfile as not collected. CMSContentDirs: content
	// directories the administrator names: in an application where two are possible, and
	// outside one, where a link of an installation ends or as a pair with its root.
	DiscoveryCMSOff bool         `json:"discovery_cms_off,omitempty"`
	CMSContentDirs  []ContentDir `json:"cms_content_dirs,omitempty"`
}

// ContentDir is an entry of cms_content_dirs: a directory (written as a path), or a pair of
// the root of WordPress or of its application and the content directory WordPress loads
// there ({"root": …, "content": …}), for a content directory no link leads to.
type ContentDir struct {
	Root    string
	Content string
}

func (c *ContentDir) UnmarshalJSON(data []byte) error {
	var path string
	if json.Unmarshal(data, &path) == nil {
		*c = ContentDir{Content: path}
		return nil
	}
	var pair struct {
		Root    *string `json:"root"`
		Content *string `json:"content"`
	}
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&pair); err != nil {
		return errors.New("an entry of cms_content_dirs is a path or a pair of root and content")
	}
	if pair.Root == nil || pair.Content == nil {
		return errors.New("a pair of cms_content_dirs names root and content")
	}
	*c = ContentDir{Root: *pair.Root, Content: *pair.Content}
	return nil
}

func (c ContentDir) MarshalJSON() ([]byte, error) {
	if c.Root == "" {
		return json.Marshal(c.Content)
	}
	return json.Marshal(map[string]string{"root": c.Root, "content": c.Content})
}

// systemDirs are never a content directory: the discovery reads no header there.
var systemDirs = []string{"/etc", "/proc", "/sys", "/dev", "/boot", "/root", "/usr"}

func contentPath(problems *Problems, field, path string) {
	absolute(problems, field, path, false)
	for _, dir := range systemDirs {
		if path == dir || strings.HasPrefix(path, dir+"/") {
			problems.add("%s: %s is not a place of applications", field, dir)
		}
	}
}

var (
	labelPattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._-]{0,62}$`)
	servicePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	systemPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$`)
	cpePartPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
)

// Problems collects everything that is wrong, so that check-config can show all at once.
type Problems []string

func (p Problems) Error() string { return strings.Join(p, "\n") }

func (p *Problems) add(format string, args ...any) { *p = append(*p, fmt.Sprintf(format, args...)) }

// Load reads and validates the configuration. ownerUID is the user that must
// own the file (0 in production). Ownership and permissions are checked on the
// opened file and on every directory above it.
func Load(files fsaccess.FS, path string, ownerUID uint32) (*Config, error) {
	file, err := fsaccess.OpenAdminFile(files, path, ownerUID)
	if err != nil {
		return nil, fmt.Errorf("configuration: %w", err)
	}
	data, err := io.ReadAll(io.LimitReader(file, maxConfigBytes+1))
	if closeErr := file.Close(); err != nil || closeErr != nil || len(data) > maxConfigBytes {
		return nil, fmt.Errorf("configuration: cannot be read or is larger than %d bytes", maxConfigBytes)
	}
	return Parse(data)
}

// Parse validates the content of a configuration file.
func Parse(data []byte) (*Config, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var cfg Config
	if err := decoder.Decode(&cfg); err != nil {
		if strings.HasPrefix(err.Error(), "json: unknown field") {
			return nil, errors.New("configuration is not valid: unknown field")
		}
		return nil, errors.New("configuration is not valid: check JSON syntax and field types")
	}
	if decoder.Decode(new(json.RawMessage)) != io.EOF {
		return nil, errors.New("configuration is not valid: content after the JSON document")
	}
	if err := validateSelection(data, cfg.Collect); err != nil {
		return nil, err
	}
	if cfg.StateFile == "" {
		cfg.StateFile = DefaultStateFile
	}
	if cfg.LogFile == "" {
		cfg.LogFile = DefaultLogFile
	}
	if cfg.MaxBodyBytes == 0 {
		cfg.MaxBodyBytes = DefaultMaxBodyBytes
	}
	if cfg.ContainerListMaxAgeHours == 0 {
		cfg.ContainerListMaxAgeHours = DefaultContainerListMaxAgeHours
	}
	if cfg.DiscoveryDir == "" {
		cfg.DiscoveryDir = DefaultDiscoveryDir
	}
	if problems := cfg.validate(); len(problems) > 0 {
		return nil, problems
	}
	return &cfg, nil
}

func absolute(problems *Problems, field, path string, detection bool) {
	switch {
	case path == "":
		problems.add("%s: is missing", field)
	case !filepath.IsAbs(path) || filepath.Clean(path) != path || path == "/":
		problems.add("%s: must be an absolute, clean path", field)
	case strings.ContainsAny(path, "*?[\x00"):
		problems.add("%s: patterns are not allowed, name the file itself", field)
	case fsaccess.DeniedName(path, detection):
		problems.add("%s: files of this name are never opened", field)
	}
}

func (c *Config) validate() Problems {
	var problems Problems

	target, err := url.Parse(c.PlatformURL)
	switch {
	case c.PlatformURL == "":
		problems.add("platform_url: is missing")
	case err != nil || target.Scheme != "https" || target.Hostname() == "":
		problems.add("platform_url: must be an https address")
	case target.User != nil || target.RawQuery != "" || target.Fragment != "":
		problems.add("platform_url: must not contain credentials, a query or a fragment")
	}
	absolute(&problems, "token_file", c.TokenFile, false)
	if !labelPattern.MatchString(c.HostLabel) {
		problems.add("host_label: 1 to 63 characters of letters, digits, space, dot, underscore, hyphen")
	}
	if c.CAFile != "" {
		absolute(&problems, "ca_file", c.CAFile, false)
	}
	absolute(&problems, "state_file", c.StateFile, false)
	absolute(&problems, "log_file", c.LogFile, false)
	if c.MaxBodyBytes < 1024 || c.MaxBodyBytes > HardMaxBodyBytes {
		problems.add("max_body_bytes: must be between 1024 and %d", HardMaxBodyBytes)
	}

	if len(c.Applications) > maxApplications {
		problems.add("applications: at most %d", maxApplications)
	}
	services := map[string]bool{}
	for i, app := range c.Applications {
		field := fmt.Sprintf("applications[%d]", i)
		if !servicePattern.MatchString(app.Service) {
			problems.add("%s.service: lower-case letters, digits, dot, underscore, hyphen", field)
		} else if services[app.Service] {
			problems.add("%s.service: configured twice", field)
		}
		services[app.Service] = true
		if !contains(Environments, app.Environment) {
			problems.add("%s.environment: one of %s", field, strings.Join(Environments, ", "))
		}
		if !systemPattern.MatchString(app.System) {
			problems.add("%s.system: the identifier of the system in the platform is missing or malformed", field)
		}
		absolute(&problems, field+".path", app.Path, true)
		seen := map[string]bool{}
		for _, kind := range app.Kind {
			if _, ok := LockfileNames[kind]; !ok || seen[kind] {
				problems.add("%s.kind: each of composer, npm, pnpm at most once", field)
			}
			seen[kind] = true
		}
		// Both write packages of the same ecosystem; the platform could not tell
		// which lockfile a package of this application comes from.
		if seen["npm"] && seen["pnpm"] {
			problems.add("%s.kind: npm and pnpm cannot be combined in one application; configure two", field)
		}
	}

	if len(c.ProductRules) > maxRules {
		problems.add("product_rules: at most %d", maxRules)
	}
	names := map[string]bool{}
	for i := range c.ProductRules {
		rule := &c.ProductRules[i]
		field := fmt.Sprintf("product_rules[%d]", i)
		if !servicePattern.MatchString(rule.Name) {
			problems.add("%s.name: lower-case letters, digits, dot, underscore, hyphen", field)
		} else if names[rule.Name] {
			problems.add("%s.name: configured twice", field)
		}
		names[rule.Name] = true
		absolute(&problems, field+".file", rule.File, true)
		if reason := RuleFileRefused(rule.File); reason != "" {
			problems.add("%s.file: %s; a rule reads the version file of a product, never a configuration", field, reason)
		}
		compiled, err := regexp.Compile(rule.Pattern)
		switch {
		case rule.Pattern == "" || len(rule.Pattern) > 256:
			problems.add("%s.pattern: 1 to 256 characters", field)
		case err != nil:
			problems.add("%s.pattern: not a valid regular expression", field)
		case compiled.NumSubexp() != 1:
			problems.add("%s.pattern: exactly one group, which captures the version", field)
		default:
			rule.Regexp = compiled
		}
		if (rule.CPEVendor == "") != (rule.CPEProduct == "") {
			problems.add("%s: cpe_vendor and cpe_product belong together", field)
		} else if rule.CPEVendor != "" &&
			(!cpePartPattern.MatchString(rule.CPEVendor) || !cpePartPattern.MatchString(rule.CPEProduct)) {
			problems.add("%s: cpe_vendor and cpe_product: lower-case letters, digits, dot, underscore, hyphen", field)
		}
	}

	if c.ContainerList != "" {
		absolute(&problems, "container_list", c.ContainerList, true)
	}
	absolute(&problems, "discovery_dir", c.DiscoveryDir, false)
	if len(c.DiscoveryExclude) > maxDiscoveryExclude {
		problems.add("discovery_exclude: at most %d", maxDiscoveryExclude)
	}
	for i, dir := range c.DiscoveryExclude {
		absolute(&problems, fmt.Sprintf("discovery_exclude[%d]", i), dir, false)
	}
	if len(c.DiscoveryInclude) > maxDiscoveryExclude {
		problems.add("discovery_include: at most %d", maxDiscoveryExclude)
	}
	for i, dir := range c.DiscoveryInclude {
		absolute(&problems, fmt.Sprintf("discovery_include[%d]", i), dir, false)
	}
	if len(c.CMSContentDirs) > MaxContentDirs {
		problems.add("cms_content_dirs: at most %d", MaxContentDirs)
	}
	for i, dir := range c.CMSContentDirs {
		contentPath(&problems, fmt.Sprintf("cms_content_dirs[%d]", i), dir.Content)
		if dir.Root != "" {
			contentPath(&problems, fmt.Sprintf("cms_content_dirs[%d].root", i), dir.Root)
		}
	}
	if c.ContainerListMaxAgeHours < 1 || c.ContainerListMaxAgeHours > 24*14 {
		problems.add("container_list_max_age_hours: between 1 and %d", 24*14)
	}

	if c.Syft != nil {
		absolute(&problems, "syft.path", c.Syft.Path, false)
		if digest, err := hex.DecodeString(c.Syft.SHA256); err != nil || len(digest) != 32 ||
			strings.ToLower(c.Syft.SHA256) != c.Syft.SHA256 {
			problems.add("syft.sha256: 64 lower-case hexadecimal characters")
		}
		if len(c.Syft.Targets) == 0 || len(c.Syft.Targets) > maxSyftTargets {
			problems.add("syft.targets: between 1 and %d", maxSyftTargets)
		}
		for i, scan := range c.Syft.Targets {
			field := fmt.Sprintf("syft.targets[%d]", i)
			absolute(&problems, field+".path", scan.Path, true)
			if scan.Service != "" && !services[scan.Service] {
				problems.add("%s.service: not a configured application", field)
			}
		}
	}
	return problems
}

// What a product rule may not point at: files that are configuration or hold
// secrets by their kind, whatever the pattern says. A careless or hostile
// pattern on such a file would carry a password out as a "version".
var (
	ruleRefusedRoots = []string{"/etc/", "/proc/", "/sys/", "/dev/", "/run/", "/root/", "/home/", "/var/log/", "/var/run/", "/boot/"}
	ruleRefusedDirs  = []string{"conf", "conf.d", "config", "configs", "configuration", "settings", "secrets", "secret", "private", "credentials", "env", ".ssh", ".git", ".aws", ".docker", ".kube", ".gnupg", "sites-enabled", "sites-available"}
	ruleRefusedExts  = []string{".conf", ".cnf", ".cfg", ".ini", ".yml", ".yaml", ".toml", ".htaccess", ".sql", ".sqlite", ".db", ".csv", ".bak", ".old", ".orig", ".swp", ".sh", ".service", ".netrc", ".npmrc", ".pypirc"}
	ruleRefusedNames = []string{
		"wp-config*.php", "config*.php", "configuration*.php", "settings*.php", "localsettings.php", "local.php", "env.php",
		"parameters*.php", "database*.php", "db*.php", "connection*.php", "defines*.php",
		"server.xml", "context.xml", "web.xml", "tomcat-users.xml", "local.xml", "settings.xml", "config*.xml", "*-site.xml",
		"application*.properties", "config*.properties", "database*.properties", "jdbc*.properties", "ldap*.properties",
		"config*.json", "appsettings*.json", "settings*.json", "secrets*.json", "auth.json", "composer.json", "package.json",
		"credentials*", "secrets*", "password*", "passwd*", "*token*", "*secret*", "dockerfile", "docker-compose*", "makefile",
	}
)

// RuleFileRefused says why a file cannot be the target of a product rule, or "".
func RuleFileRefused(path string) string {
	lower := strings.ToLower(path)
	for _, root := range ruleRefusedRoots {
		if strings.HasPrefix(lower, root) {
			return "files below " + strings.TrimSuffix(root, "/") + " are not read by rules"
		}
	}
	elements := strings.Split(strings.Trim(lower, "/"), "/")
	name := elements[len(elements)-1]
	for _, element := range elements[:len(elements)-1] {
		if contains(ruleRefusedDirs, element) {
			return "files in a directory named " + element + " are not read by rules"
		}
	}
	for _, ext := range ruleRefusedExts {
		if strings.HasSuffix(name, ext) {
			return "files ending in " + ext + " are configuration"
		}
	}
	for _, pattern := range ruleRefusedNames {
		if ok, _ := filepath.Match(pattern, name); ok {
			return "files of this name are configuration"
		}
	}
	return ""
}

func contains(list []string, value string) bool {
	for _, item := range list {
		if item == value {
			return true
		}
	}
	return false
}

var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9._~+/=-]{20,512}$`)

// ReadToken reads the identifier of the host. The file must not be accessible
// to others; its content never appears in output or logs.
func ReadToken(files fsaccess.FS, path string) (string, error) {
	info, err := files.Stat(path)
	if err != nil {
		return "", fmt.Errorf("token_file: %w", err)
	}
	if info.Mode.Perm()&0o007 != 0 {
		return "", fmt.Errorf("token_file: must not be accessible to others (mode %04o)", info.Mode.Perm())
	}
	data, err := fsaccess.ReadLimited(files, path, 1024)
	if err != nil {
		return "", fmt.Errorf("token_file: %w", err)
	}
	token := strings.TrimSpace(string(data))
	if !tokenPattern.MatchString(token) {
		return "", errors.New("token_file: does not contain a token (one line, 20 to 512 characters)")
	}
	return token, nil
}
