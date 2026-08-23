package main

import (
	"context"
	"errors"
	"io"
	"os"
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
type Store interface {
	Get(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error)
	Head(ctx context.Context, key string) (ObjectInfo, error)
	Put(ctx context.Context, key string, r io.Reader, size int64, opts PutOpts) error
	Delete(ctx context.Context, key string) error
	List(ctx context.Context, prefix string) ([]ObjectInfo, error)
}

func storeKindFromEnv() string {
	kind := strings.ToLower(strings.TrimSpace(os.Getenv("STORE")))
	if kind == "" {
		if strings.TrimSpace(os.Getenv("S3_BUCKET")) != "" {
			return "s3"
		}
		return "fs"
	}
	if kind == "filesystem" {
		return "fs"
	}
	return kind
}

func newStoreFromEnv(dataDir string) (Store, string, error) {
	kind := storeKindFromEnv()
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
