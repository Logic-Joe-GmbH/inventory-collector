package identity

import (
	"path"
	"regexp"
	"strings"
)

// Origin must cover both the original and the resolved location. Under /srv
// discovery must explicitly distinguish PersonDirectory from SystemDirectory.
// Unknown and Verified alone do not establish ownership there.
type Origin uint8

const (
	Unknown Origin = iota
	Sensitive
	Verified
	PersonDirectory
	SystemDirectory
)

type Kind string

const (
	Program     Kind = "program"
	Application Kind = "application"
	Mount       Kind = "mount"
	Process     Kind = "process"
	Service     Kind = "service"
	Image       Kind = "image"
)

// LocalName always has a key on success. An empty Label means key only.
// Never fall back to the input, even for diagnostics.
type LocalName struct {
	Key   LocalKey
	Label string
}

var (
	localToken   = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")
	appToken     = regexp.MustCompile("^[a-z0-9][a-z0-9_-]{0,39}$")
	serviceToken = regexp.MustCompile("^[A-Za-z0-9._-]{1,63}$")
	keyLike      = regexp.MustCompile("(?i)^([a-f0-9]{12,}|app-[a-f0-9]{6}(-[0-9]+)?)$")
	ipLike       = regexp.MustCompile("^[0-9]+([.][0-9]+){3}$")
)

func safeToken(s string) bool {
	return localToken.MatchString(s) && !keyLike.MatchString(s)
}

func (p *Policy) hiddenLocation(s string, origin Origin) bool {
	if strings.ContainsAny(s, ":?#%@") {
		return true
	}
	if strings.HasPrefix(s, "/srv/") && origin != SystemDirectory {
		return true
	}
	for _, prefix := range []string{
		"/home", "/var/home", "/root", "/tmp", "/var/tmp", "/usr/tmp", "/run", "/var/run", "/media", "/dev/shm",
		"/var/lib/docker", "/var/lib/containers",
	} {
		if s == prefix || strings.HasPrefix(s, prefix+"/") {
			return true
		}
	}
	node := p.homes
	for part := range strings.SplitSeq(s[1:], "/") {
		if node.home {
			return true
		}
		node = node.children[part]
		if node == nil {
			return false
		}
	}
	return node.home
}

func safeMount(s string) bool {
	if s == "/" {
		return true
	}
	if len(s) > 255 || strings.HasPrefix(s, "/opt/") {
		return false
	}
	for part := range strings.SplitSeq(s[1:], "/") {
		if !safeToken(part) {
			return false
		}
	}
	return true
}

// Local takes an absolute path for Program, Application and Mount, raw comm
// for Process, a verified Compose service or a single local image name for
// Service and Image. Supply source paths for derived labels and aliases,
// including the original path before resolution. They only restrict labels.
func (p *Policy) Local(kind Kind, slot SlotKey, value string, origin Origin, sources ...string) (LocalName, error) {
	if p == nil || p.salt == nil {
		return LocalName{}, errSalt
	}
	switch kind {
	case Program, Application, Mount:
		clean, ok := normalize(value, true)
		if !ok {
			return LocalName{}, errInvalid
		}
		value = clean
		if p.hiddenLocation(value, origin) {
			origin = Sensitive
		}
	case Process, Service, Image:
		if !validText(value, 255) {
			return LocalName{}, errInvalid
		}
	default:
		return LocalName{}, errInvalid
	}
	for _, source := range sources {
		clean, ok := normalize(source, true)
		if !ok {
			return LocalName{}, errInvalid
		}
		if p.hiddenLocation(clean, origin) {
			origin = Sensitive
		}
	}
	if !validSlot(slot) {
		return LocalName{}, errInvalid
	}
	key, err := p.derive("local-name-v1", string(kind), string(slot), value)
	if err != nil {
		return LocalName{}, err
	}
	result := LocalName{Key: LocalKey(key)}
	allowed := origin == Verified || origin == SystemDirectory || (kind == Process && origin == Unknown)
	if p.opts.NoNames || !allowed {
		return result, nil
	}
	switch kind {
	case Program:
		if base := path.Base(value); safeToken(base) {
			result.Label = base
		}
	case Application:
		if base := path.Base(value); !p.opts.DiscoveryNoLabels && appToken.MatchString(base) && safeToken(base) {
			result.Label = base
		}
	case Mount:
		if safeMount(value) {
			result.Label = value
		}
	case Process:
		// Exact spelling only. This label is never evidence of installation.
		switch value {
		case "nginx", "apache2", "postgres", "mysqld", "redis-server", "node", "php-fpm":
			result.Label = value
		}
	case Service:
		if serviceToken.MatchString(value) && !keyLike.MatchString(value) && !ipLike.MatchString(value) && value != "." && value != ".." {
			result.Label = value
		}
	case Image:
		if safeToken(value) {
			result.Label = value
		}
	}
	return result, nil
}
