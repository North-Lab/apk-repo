package main

import (
	"context"
	"errors"
	"io"
	"strings"
)

var errNotFound = errors.New("object not found")

// ObjectInfo is metadata for a stored object.
type ObjectInfo struct {
	Key          string
	Size         int64
	ContentType  string
	CacheControl string
	SHA256       string // hex, if known
}

// PutOpts is metadata applied on Put.
type PutOpts struct {
	ContentType  string
	CacheControl string
	SHA256       string
}

// Store is the object backend. Keys are os/<arch>/<filename> or os/melange.rsa.pub.
//
// GET Range: S3Store.GetRange passes the HTTP Range through to GetObject so a
// byte slice does not download the whole object. FS and mem Get return a
// seekable body so the server can use http.ServeContent.
type Store interface {
	Get(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error)
	Head(ctx context.Context, key string) (ObjectInfo, error)
	Put(ctx context.Context, key string, r io.Reader, size int64, opts PutOpts) error
	Delete(ctx context.Context, key string) error
	List(ctx context.Context, prefix string) ([]ObjectInfo, error)
}

// rangeGetter is implemented by backends that can fetch a byte slice remotely
// (S3 GetObject Range). Optional; seekable Get bodies use http.ServeContent.
type rangeGetter interface {
	GetRange(ctx context.Context, key, byteRange string) (io.ReadCloser, ObjectInfo, string, error)
}

func storeKindFromEnv() (string, error) {
	kind, err := lookupSetting("STORE")
	if err != nil {
		return "", err
	}
	kind = strings.ToLower(strings.TrimSpace(kind))
	if kind == "" {
		bucket, err := lookupSetting("S3_BUCKET")
		if err != nil {
			return "", err
		}
		if strings.TrimSpace(bucket) != "" {
			return "s3", nil
		}
		return "fs", nil
	}
	if kind == "filesystem" {
		return "fs", nil
	}
	return kind, nil
}

func newStoreFromEnv(dataDir string) (Store, string, error) {
	kind, err := storeKindFromEnv()
	if err != nil {
		return nil, "", err
	}
	switch kind {
	case "fs":
		st, err := NewFSStore(dataDir)
		return st, "fs", err
	case "s3":
		st, err := NewS3StoreFromEnv(context.Background())
		return st, "s3", err
	default:
		return nil, kind, errors.New("STORE must be fs or s3")
	}
}
