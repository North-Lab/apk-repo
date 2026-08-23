package main

import (
	"context"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// FSStore keeps objects under root using the current DATA_DIR layout.
type FSStore struct {
	root string
}

func NewFSStore(root string) (*FSStore, error) {
	if root == "" {
		return nil, errors.New("DATA_DIR is required for STORE=fs")
	}
	if err := os.MkdirAll(filepath.Join(root, "os"), 0o755); err != nil {
		return nil, err
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	return &FSStore{root: abs}, nil
}

func (s *FSStore) path(key string) (string, error) {
	key = strings.TrimPrefix(filepath.ToSlash(key), "/")
	if key == "" || strings.Contains(key, "..") {
		return "", errors.New("invalid store key")
	}
	dest := filepath.Join(s.root, filepath.FromSlash(key))
	rel, err := filepath.Rel(s.root, dest)
	if err != nil || strings.HasPrefix(rel, "..") {
		return "", errors.New("path traversal")
	}
	return dest, nil
}

func (s *FSStore) Get(_ context.Context, key string) (io.ReadCloser, ObjectInfo, error) {
	info, err := s.Head(context.Background(), key)
	if err != nil {
		return nil, ObjectInfo{}, err
	}
	p, err := s.path(key)
	if err != nil {
		return nil, ObjectInfo{}, err
	}
	f, err := os.Open(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ObjectInfo{}, errNotFound
		}
		return nil, ObjectInfo{}, err
	}
	return f, info, nil
}

func (s *FSStore) Head(_ context.Context, key string) (ObjectInfo, error) {
	p, err := s.path(key)
	if err != nil {
		return ObjectInfo{}, err
	}
	st, err := os.Stat(p)
	if err != nil {
		if os.IsNotExist(err) {
			return ObjectInfo{}, errNotFound
		}
		return ObjectInfo{}, err
	}
	if st.IsDir() {
		return ObjectInfo{}, errNotFound
	}
	sum, err := hashFile(p)
	if err != nil {
		return ObjectInfo{}, err
	}
	name := filepath.Base(p)
	return ObjectInfo{
		Key:          strings.TrimPrefix(filepath.ToSlash(key), "/"),
		Size:         st.Size(),
		ContentType:  contentType(name),
		CacheControl: cacheControl(name),
		SHA256:       hex.EncodeToString(sum),
	}, nil
}

func (s *FSStore) Put(_ context.Context, key string, r io.Reader, _ int64, opts PutOpts) error {
	p, err := s.path(key)
	if err != nil {
		return err
	}
	data, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	return writeAtomic(p, data)
}

func (s *FSStore) Delete(_ context.Context, key string) error {
	p, err := s.path(key)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil {
		if os.IsNotExist(err) {
			return errNotFound
		}
		return err
	}
	return nil
}

func (s *FSStore) List(_ context.Context, prefix string) ([]ObjectInfo, error) {
	prefix = strings.TrimPrefix(filepath.ToSlash(prefix), "/")
	root := s.root
	if prefix != "" {
		root = filepath.Join(s.root, filepath.FromSlash(prefix))
	}
	if _, err := os.Stat(root); err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []ObjectInfo
	err := filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return err
		}
		if info.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(s.root, path)
		if err != nil {
			return err
		}
		key := filepath.ToSlash(rel)
		if prefix != "" && !strings.HasPrefix(key, prefix) {
			return nil
		}
		sum, err := hashFile(path)
		if err != nil {
			return err
		}
		name := filepath.Base(path)
		out = append(out, ObjectInfo{
			Key:          key,
			Size:         info.Size(),
			ContentType:  contentType(name),
			CacheControl: cacheControl(name),
			SHA256:       hex.EncodeToString(sum),
		})
		return nil
	})
	if err != nil && !os.IsNotExist(err) {
		return nil, err
	}
	return out, nil
}
