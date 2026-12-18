package connectivity

const (
	StorageLocal   = "local"
	StorageMounted = "mounted"
	CacheMemory    = "memory"
	CacheDisk      = "disk"
)

// Mode keeps legacy storage definitions (which omitted backend) readable.
func (s Storage) Mode() string {
	if s.Backend == "" {
		return StorageLocal
	}
	return s.Backend
}

func (s Storage) Valid() bool {
	return validRoot(s.Root) && (s.Mode() == StorageLocal || s.Mode() == StorageMounted)
}

// ValidObjectPath deliberately shares the existing canonical service path
// grammar. It accepts relative file names only, never directories or URLs.
func ValidObjectPath(name string) bool {
	return name != "" && ValidPath("/"+name) && name[0] != '/' && !ReservedFilePath(name)
}

// CachePolicy describes a budget, not cache data or authorization. Origin
// no-store/private and unsupported variation must always be respected.
type CachePolicy struct {
	Mode              string `json:"mode"`
	MaxBytes          int64  `json:"max_bytes"`
	MaxObjectBytes    int64  `json:"max_object_bytes"`
	DefaultTTLSeconds int    `json:"default_ttl_seconds"`
	MaxTTLSeconds     int    `json:"max_ttl_seconds"`
	CacheRanges       bool   `json:"cache_ranges,omitempty"`
	SegmentBytes      int64  `json:"segment_bytes,omitempty"`
}

func (p CachePolicy) Valid() bool {
	if p.Mode != CacheMemory && p.Mode != CacheDisk {
		return false
	}
	limit := int64(1 << 40)
	if p.Mode == CacheMemory {
		limit = 256 << 20
	}
	if p.MaxBytes < 1 || p.MaxBytes > limit || p.MaxObjectBytes < 1 || p.MaxObjectBytes > p.MaxBytes ||
		p.DefaultTTLSeconds < 1 || p.MaxTTLSeconds < p.DefaultTTLSeconds || p.MaxTTLSeconds > 30*86400 {
		return false
	}
	if p.CacheRanges {
		return p.Mode == CacheDisk && p.SegmentBytes >= 64<<10 && p.SegmentBytes <= 8<<20 &&
			p.SegmentBytes <= p.MaxObjectBytes && p.SegmentBytes&(p.SegmentBytes-1) == 0
	}
	return p.SegmentBytes == 0
}
