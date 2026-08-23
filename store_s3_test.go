package main

import (
	"bytes"
	"context"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
)

type fakeS3 struct {
	mu   sync.Mutex
	data map[string]fakeObj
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
	obj, ok := f.data[aws.ToString(in.Key)]
	if !ok {
		return nil, errNotFound
	}
	n := int64(len(obj.body))
	return &s3.GetObjectOutput{
		Body:          io.NopCloser(bytes.NewReader(obj.body)),
		ContentLength: &n,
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
	t.Setenv("S3_BUCKET", "")
	if storeKindFromEnv() != "fs" {
		t.Fatal("empty should be fs")
	}
	t.Setenv("S3_BUCKET", "apk")
	if storeKindFromEnv() != "s3" {
		t.Fatal("bucket without STORE should default s3")
	}
	t.Setenv("STORE", "fs")
	if storeKindFromEnv() != "fs" {
		t.Fatal("STORE=fs wins")
	}
}
