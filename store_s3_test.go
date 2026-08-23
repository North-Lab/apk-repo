package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

type fakeS3 struct {
	mu          sync.Mutex
	data        map[string]fakeObj
	lastRange *string
}

type fakeObj struct {
	body  []byte
	ctype string
	cache string
	meta  map[string]string
}

func newFakeS3() *fakeS3 {
	return &fakeS3{data: make(map[string]fakeObj)}
}

func (f *fakeS3) GetObject(_ context.Context, in *s3.GetObjectInput, _ ...func(*s3.Options)) (*s3.GetObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.lastRange = in.Range
	obj, ok := f.data[aws.ToString(in.Key)]
	if !ok {
		return nil, errNotFound
	}
	body := obj.body
	full := int64(len(body))
	n := full
	var contentRange *string
	if rng := aws.ToString(in.Range); rng != "" {
		start, end, err := parseSingleByteRange(rng, full)
		if err != nil {
			return nil, fmt.Errorf("InvalidRange: %w", err)
		}
		body = body[start : end+1]
		n = int64(len(body))
		cr := contentRangeHeader(start, end, full)
		contentRange = &cr
	}
	return &s3.GetObjectOutput{
		Body:          io.NopCloser(bytes.NewReader(body)),
		ContentLength: &n,
		ContentRange:  contentRange,
		ContentType:   aws.String(obj.ctype),
		CacheControl:  aws.String(obj.cache),
		Metadata:      obj.meta,
	}, nil
}

func (f *fakeS3) HeadObject(_ context.Context, in *s3.HeadObjectInput, _ ...func(*s3.Options)) (*s3.HeadObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	obj, ok := f.data[aws.ToString(in.Key)]
	if !ok {
		return nil, errNotFound
	}
	n := int64(len(obj.body))
	return &s3.HeadObjectOutput{
		ContentLength: &n,
		ContentType:   aws.String(obj.ctype),
		CacheControl:  aws.String(obj.cache),
		Metadata:      obj.meta,
	}, nil
}

func (f *fakeS3) PutObject(_ context.Context, in *s3.PutObjectInput, _ ...func(*s3.Options)) (*s3.PutObjectOutput, error) {
	body, err := io.ReadAll(in.Body)
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.data[aws.ToString(in.Key)] = fakeObj{
		body:  body,
		ctype: aws.ToString(in.ContentType),
		cache: aws.ToString(in.CacheControl),
		meta:  in.Metadata,
	}
	return &s3.PutObjectOutput{}, nil
}

func (f *fakeS3) DeleteObject(_ context.Context, in *s3.DeleteObjectInput, _ ...func(*s3.Options)) (*s3.DeleteObjectOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.data, aws.ToString(in.Key))
	return &s3.DeleteObjectOutput{}, nil
}

func (f *fakeS3) ListObjectsV2(_ context.Context, in *s3.ListObjectsV2Input, _ ...func(*s3.Options)) (*s3.ListObjectsV2Output, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	prefix := aws.ToString(in.Prefix)
	var contents []types.Object
	for k, obj := range f.data {
		if prefix != "" && !strings.HasPrefix(k, prefix) {
			continue
		}
		n := int64(len(obj.body))
		key := k
		contents = append(contents, types.Object{Key: &key, Size: &n})
	}
	trunc := false
	return &s3.ListObjectsV2Output{Contents: contents, IsTruncated: &trunc}, nil
}

func TestS3StorePrefixAndMetadata(t *testing.T) {
	fake := newFakeS3()
	st := NewS3StoreWithClient(fake, "apk-repo", "prod")
	ctx := context.Background()
	body := dummyAPK("s3pkg", "1.0-r0")
	if err := st.Put(ctx, "os/x86_64/s3pkg-1.0-r0.apk", bytes.NewReader(body), int64(len(body)), PutOpts{
		SHA256:       "deadbeef",
		CacheControl: cacheControl("s3pkg-1.0-r0.apk"),
		ContentType:  contentType("s3pkg-1.0-r0.apk"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, ok := fake.data["prod/os/x86_64/s3pkg-1.0-r0.apk"]; !ok {
		t.Fatalf("object not stored under prefix: %#v", fake.data)
	}
	info, err := st.Head(ctx, "os/x86_64/s3pkg-1.0-r0.apk")
	if err != nil {
		t.Fatal(err)
	}
	if info.SHA256 != "deadbeef" {
		t.Fatalf("sha metadata %q", info.SHA256)
	}
	if info.CacheControl != cacheControl("s3pkg-1.0-r0.apk") {
		t.Fatalf("cache %q", info.CacheControl)
	}
	rc, _, err := st.Get(ctx, "os/x86_64/s3pkg-1.0-r0.apk")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	rc.Close()
	if !bytes.Equal(got, body) {
		t.Fatal("get body mismatch")
	}
	list, err := st.List(ctx, "os/x86_64/")
	if err != nil || len(list) != 1 || list[0].Key != "os/x86_64/s3pkg-1.0-r0.apk" {
		t.Fatalf("list: %v %#v", err, list)
	}

	idx := []byte("# fake APKINDEX\ns3pkg-1.0-r0.apk\n")
	if err := st.Put(ctx, "os/x86_64/APKINDEX.tar.gz", bytes.NewReader(idx), int64(len(idx)), PutOpts{
		CacheControl: "no-store",
	}); err != nil {
		t.Fatal(err)
	}
	hi, err := st.Head(ctx, "os/x86_64/APKINDEX.tar.gz")
	if err != nil || hi.CacheControl != "no-store" {
		t.Fatalf("index cache %v %q", err, hi.CacheControl)
	}
}

func TestS3StoreTwoApksIndex(t *testing.T) {
	assertTwoApkIndex(t, NewS3StoreWithClient(newFakeS3(), "apk-repo", "repo"))
}

func TestS3StoreGetRangePassesThrough(t *testing.T) {
	fake := newFakeS3()
	st := NewS3StoreWithClient(fake, "apk-repo", "prod")
	ctx := context.Background()
	body := dummyAPK("s3pkg", "1.0-r0")
	if err := st.Put(ctx, "os/x86_64/s3pkg-1.0-r0.apk", bytes.NewReader(body), int64(len(body)), PutOpts{}); err != nil {
		t.Fatal(err)
	}

	rc, info, cr, err := st.GetRange(ctx, "os/x86_64/s3pkg-1.0-r0.apk", "bytes=0-0")
	if err != nil {
		t.Fatal(err)
	}
	got, _ := io.ReadAll(rc)
	rc.Close()
	if aws.ToString(fake.lastRange) != "bytes=0-0" {
		t.Fatalf("GetObject Range = %q", aws.ToString(fake.lastRange))
	}
	if len(got) != 1 || got[0] != body[0] {
		t.Fatalf("ranged body %x", got)
	}
	if info.Size != int64(len(body)) {
		t.Fatalf("info.Size should be full object %d, got %d", len(body), info.Size)
	}
	if cr != contentRangeHeader(0, 0, int64(len(body))) {
		t.Fatalf("Content-Range %q", cr)
	}

	_, _, _, err = st.GetRange(ctx, "os/x86_64/s3pkg-1.0-r0.apk", fmt.Sprintf("bytes=%d-%d", len(body), len(body)+8))
	if !errors.Is(err, errUnsatisfiableRange) {
		t.Fatalf("unsatisfiable: %v", err)
	}
}

func TestS3StoreMissingIsNotFound(t *testing.T) {
	st := NewS3StoreWithClient(newFakeS3(), "apk-repo", "")
	_, err := st.Head(context.Background(), "os/x86_64/missing.apk")
	if !isNotFound(err) {
		t.Fatalf("head missing: %v", err)
	}
	_, _, err = st.Get(context.Background(), "os/x86_64/missing.apk")
	if !isNotFound(err) {
		t.Fatalf("get missing: %v", err)
	}
}

func TestStoreKindFromEnv(t *testing.T) {
	t.Setenv("STORE", "")
	t.Setenv("STORE_FILE", "")
	t.Setenv("STORE__FILE", "")
	t.Setenv("S3_BUCKET", "")
	t.Setenv("S3_BUCKET_FILE", "")
	t.Setenv("S3_BUCKET__FILE", "")
	kind, err := storeKindFromEnv()
	if err != nil || kind != "fs" {
		t.Fatalf("empty should be fs: %q %v", kind, err)
	}
	t.Setenv("S3_BUCKET", "apk")
	kind, err = storeKindFromEnv()
	if err != nil || kind != "s3" {
		t.Fatalf("bucket without STORE should default s3: %q %v", kind, err)
	}
	t.Setenv("STORE", "fs")
	kind, err = storeKindFromEnv()
	if err != nil || kind != "fs" {
		t.Fatalf("STORE=fs wins: %q %v", kind, err)
	}
}

func TestS3ConfigFromEnvFilesOnly(t *testing.T) {
	clearS3Env(t)
	t.Setenv("S3_BUCKET_FILE", writeSecret(t, "bucket", "apk-from-file\n"))
	t.Setenv("S3_PREFIX_FILE", writeSecret(t, "prefix", "prod\n"))
	t.Setenv("S3_ENDPOINT__FILE", writeSecret(t, "endpoint", "http://minio:9000\n"))
	t.Setenv("S3_REGION_FILE", writeSecret(t, "region", "eu-west-1\n"))
	t.Setenv("S3_PATH_STYLE_FILE", writeSecret(t, "pathstyle", "true\n"))
	t.Setenv("AWS_ACCESS_KEY_ID_FILE", writeSecret(t, "akid", "AKIAFILE\n"))
	t.Setenv("AWS_SECRET_ACCESS_KEY_FILE", writeSecret(t, "secret", "secret-from-file\n"))
	t.Setenv("AWS_SESSION_TOKEN_FILE", writeSecret(t, "token", "session-from-file\n"))
	cfg, err := s3ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Bucket != "apk-from-file" || cfg.Prefix != "prod" || cfg.Endpoint != "http://minio:9000" {
		t.Fatalf("s3 fields: %#v", cfg)
	}
	if cfg.Region != "eu-west-1" || !cfg.PathStyle {
		t.Fatalf("region/path-style: %#v", cfg)
	}
	if cfg.AccessKey != "AKIAFILE" || cfg.SecretKey != "secret-from-file" || cfg.SessionToken != "session-from-file" {
		t.Fatalf("creds should come from *_FILE, not process env")
	}

	st, err := NewS3StoreFromEnv(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if st.bucket != "apk-from-file" || st.prefix != "prod" {
		t.Fatalf("store constructed from files: bucket=%q prefix=%q", st.bucket, st.prefix)
	}
}

func TestS3ConfigAccessIDAliasFromFile(t *testing.T) {
	clearS3Env(t)
	t.Setenv("S3_BUCKET", "apk")
	t.Setenv("AWS_ACCESS_ID_FILE", writeSecret(t, "akid", "alias-key\n"))
	t.Setenv("AWS_SECRET_ACCESS_KEY__FILE", writeSecret(t, "secret", "alias-secret\n"))
	cfg, err := s3ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AccessKey != "alias-key" || cfg.SecretKey != "alias-secret" {
		t.Fatalf("alias: %#v", cfg)
	}
}

func TestS3ConfigSharedFilesArePaths(t *testing.T) {
	clearS3Env(t)
	t.Setenv("S3_BUCKET", "apk")
	credsPath := writeSecret(t, "credentials", "[default]\n")
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE_FILE", writeSecret(t, "creds-path", credsPath+"\n"))
	t.Setenv("AWS_CONFIG_FILE_FILE", writeSecret(t, "config-path", "/tmp/aws-config\n"))
	t.Setenv("AWS_PROFILE_FILE", writeSecret(t, "profile", "ci\n"))
	cfg, err := s3ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.SharedCredentialsFile != credsPath {
		t.Fatalf("shared creds path %q", cfg.SharedCredentialsFile)
	}
	if cfg.SharedConfigFile != "/tmp/aws-config" || cfg.Profile != "ci" {
		t.Fatalf("config/profile: %#v", cfg)
	}
}

func clearS3Env(t *testing.T) {
	t.Helper()
	for _, name := range []string{
		"STORE", "STORE_FILE", "STORE__FILE",
		"S3_BUCKET", "S3_BUCKET_FILE", "S3_BUCKET__FILE",
		"S3_PREFIX", "S3_PREFIX_FILE", "S3_PREFIX__FILE",
		"S3_ENDPOINT", "S3_ENDPOINT_FILE", "S3_ENDPOINT__FILE",
		"S3_REGION", "S3_REGION_FILE", "S3_REGION__FILE",
		"S3_PATH_STYLE", "S3_PATH_STYLE_FILE", "S3_PATH_STYLE__FILE",
		"AWS_REGION", "AWS_REGION_FILE", "AWS_REGION__FILE",
		"AWS_DEFAULT_REGION", "AWS_DEFAULT_REGION_FILE", "AWS_DEFAULT_REGION__FILE",
		"AWS_ACCESS_KEY_ID", "AWS_ACCESS_KEY_ID_FILE", "AWS_ACCESS_KEY_ID__FILE",
		"AWS_ACCESS_ID", "AWS_ACCESS_ID_FILE", "AWS_ACCESS_ID__FILE",
		"AWS_SECRET_ACCESS_KEY", "AWS_SECRET_ACCESS_KEY_FILE", "AWS_SECRET_ACCESS_KEY__FILE",
		"AWS_SESSION_TOKEN", "AWS_SESSION_TOKEN_FILE", "AWS_SESSION_TOKEN__FILE",
		"AWS_PROFILE", "AWS_PROFILE_FILE", "AWS_PROFILE__FILE",
		"AWS_SHARED_CREDENTIALS_FILE", "AWS_SHARED_CREDENTIALS_FILE_FILE", "AWS_SHARED_CREDENTIALS_FILE__FILE",
		"AWS_CONFIG_FILE", "AWS_CONFIG_FILE_FILE", "AWS_CONFIG_FILE__FILE",
	} {
		t.Setenv(name, "")
	}
}
