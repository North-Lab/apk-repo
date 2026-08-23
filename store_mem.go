package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"path"
	"strings"
	"sync"
)

// MemStore is an in-memory Store used as an S3 stand-in in tests.
type MemStore struct {
	mu   sync.RWMutex
	data map[string]memObj
}

type memObj struct {
	body []byte
	info ObjectInfo
}

func NewMemStore() *MemStore {
	return &MemStore{data: make(map[string]memObj)}
}

func (s *MemStore) Get(_ context.Context, key string) (io.ReadCloser, ObjectInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	obj, ok := s.data[normalizeKey(key)]
	if !ok {
		return nil, ObjectInfo{}, errNotFound
	}
	return byteBody{bytes.NewReader(obj.body)}, obj.info, nil
}

// byteBody is a seekable in-memory object so http.ServeContent can honor Range.
type byteBody struct{ *bytes.Reader }

func (byteBody) Close() error { return nil }

func (s *MemStore) Head(_ context.Context, key string) (ObjectInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	obj, ok := s.data[normalizeKey(key)]
	if !ok {
		return ObjectInfo{}, errNotFound
	}
	return obj.info, nil
}

func (s *MemStore) Put(_ context.Context, key string, r io.Reader, _ int64, opts PutOpts) error {
	body, err := io.ReadAll(r)
	if err != nil {
		return err
	}
	key = normalizeKey(key)
	sum := opts.SHA256
	if sum == "" {
		h := sha256.Sum256(body)
		sum = hex.EncodeToString(h[:])
	}
	name := path.Base(key)
	ctype := opts.ContentType
	if ctype == "" {
		ctype = contentType(name)
	}
	cache := opts.CacheControl
	if cache == "" {
		cache = cacheControl(name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data[key] = memObj{
		body: body,
		info: ObjectInfo{
			Key:          key,
			Size:         int64(len(body)),
			ContentType:  ctype,
			CacheControl: cache,
			SHA256:       sum,
		},
	}
	return nil
}

func (s *MemStore) Delete(_ context.Context, key string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	key = normalizeKey(key)
	if _, ok := s.data[key]; !ok {
		return errNotFound
	}
	delete(s.data, key)
	return nil
}

func (s *MemStore) List(_ context.Context, prefix string) ([]ObjectInfo, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	prefix = normalizeKey(prefix)
	var out []ObjectInfo
	for k, obj := range s.data {
		if prefix == "" || strings.HasPrefix(k, prefix) {
			out = append(out, obj.info)
		}
	}
	return out, nil
}

func normalizeKey(key string) string {
	return strings.TrimPrefix(strings.ReplaceAll(key, `\`, "/"), "/")
}
