package software

// Publication binds an immutable release asset and its exact verification.
// Only Enabled may be changed after creation.
type Publication struct {
	ID               string `json:"id"`
	Revision         uint64 `json:"revision"`
	SoftwareID       string `json:"software_id"`
	SoftwareRevision uint64 `json:"software_revision"`
	ReleaseID        string `json:"release_id"`
	AssetID          string `json:"asset_id"`
	VerificationID   string `json:"verification_id"`
	Digest           string `json:"digest"`
	Enabled          bool   `json:"enabled"`
}

func (p Publication) Valid() bool {
	return ValidID(p.ID) && validRevision(p.Revision) && ValidID(p.SoftwareID) && validRevision(p.SoftwareRevision) && ValidDigest(p.ReleaseID) && assetIdentifier.MatchString(p.AssetID) && ValidDigest(p.VerificationID) && ValidDigest(p.Digest)
}

type ArtifactRecord struct {
	Digest    string        `json:"digest"`
	Size      int64         `json:"size"`
	State     ArtifactState `json:"state"`
	CreatedAt int64         `json:"created_at"`
}
type RetentionPolicy struct {
	Revision          uint64 `json:"revision"`
	MinimumAgeSeconds int64  `json:"minimum_age_seconds"`
}

func (p RetentionPolicy) Valid() bool {
	return validRevision(p.Revision) && p.MinimumAgeSeconds >= 3600 && p.MinimumAgeSeconds <= 365*24*3600
}
