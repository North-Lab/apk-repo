package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"path"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/aws-sdk-go-v2/service/s3/types"
	"github.com/aws/smithy-go"
)

const sha256Meta = "sha256"

// s3API is the subset of the AWS S3 client used by S3Store.
type s3API interface {
	GetObject(ctx context.Context, params *s3.GetObjectInput, optFns ...func(*s3.Options)) (*s3.GetObjectOutput, error)
	HeadObject(ctx context.Context, params *s3.HeadObjectInput, optFns ...func(*s3.Options)) (*s3.HeadObjectOutput, error)
	PutObject(ctx context.Context, params *s3.PutObjectInput, optFns ...func(*s3.Options)) (*s3.PutObjectOutput, error)
	DeleteObject(ctx context.Context, params *s3.DeleteObjectInput, optFns ...func(*s3.Options)) (*s3.DeleteObjectOutput, error)
	ListObjectsV2(ctx context.Context, params *s3.ListObjectsV2Input, optFns ...func(*s3.Options)) (*s3.ListObjectsV2Output, error)
}

// S3Store is an S3-compatible backend (AWS, MinIO, Garage, R2, Ceph).
type S3Store struct {
	client s3API
	bucket string
	prefix string
}

type S3Config struct {
	Bucket                string
	Prefix                string
	Endpoint              string
	Region                string
	PathStyle             bool
	AccessKey             string
	SecretKey             string
	SessionToken          string
	Profile               string
	SharedCredentialsFile string
	SharedConfigFile      string
}

func NewS3StoreFromEnv(ctx context.Context) (*S3Store, error) {
	cfg, err := s3ConfigFromEnv()
	if err != nil {
		return nil, err
	}
	return NewS3Store(ctx, cfg)
}

func s3ConfigFromEnv() (S3Config, error) {
	var cfg S3Config
	var err error
	if cfg.Bucket, err = lookupSetting("S3_BUCKET"); err != nil {
		return cfg, err
	}
	if cfg.Prefix, err = lookupSetting("S3_PREFIX"); err != nil {
		return cfg, err
	}
	if cfg.Endpoint, err = lookupSetting("S3_ENDPOINT"); err != nil {
		return cfg, err
	}
	if cfg.Region, err = lookupSettingAny("S3_REGION", "AWS_REGION", "AWS_DEFAULT_REGION"); err != nil {
		return cfg, err
	}
	pathStyle, err := lookupSetting("S3_PATH_STYLE")
	if err != nil {
		return cfg, err
	}
	cfg.PathStyle = parseBoolish(pathStyle)
	if cfg.AccessKey, err = lookupSettingAny("AWS_ACCESS_KEY_ID", "AWS_ACCESS_ID"); err != nil {
		return cfg, err
	}
	if cfg.SecretKey, err = lookupSetting("AWS_SECRET_ACCESS_KEY"); err != nil {
		return cfg, err
	}
	if cfg.SessionToken, err = lookupSetting("AWS_SESSION_TOKEN"); err != nil {
		return cfg, err
	}
	if cfg.Profile, err = lookupSetting("AWS_PROFILE"); err != nil {
		return cfg, err
	}
	if cfg.SharedCredentialsFile, err = lookupSetting("AWS_SHARED_CREDENTIALS_FILE"); err != nil {
		return cfg, err
	}
	if cfg.SharedConfigFile, err = lookupSetting("AWS_CONFIG_FILE"); err != nil {
		return cfg, err
	}
	cfg.Bucket = strings.TrimSpace(cfg.Bucket)
	cfg.Prefix = strings.TrimSpace(cfg.Prefix)
	cfg.Endpoint = strings.TrimSpace(cfg.Endpoint)
	cfg.Region = strings.TrimSpace(cfg.Region)
	return cfg, nil
}

func parseBoolish(raw string) bool {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "1", "true", "yes", "on":
		return true
	default:
		return false
	}
}

func NewS3Store(ctx context.Context, sc S3Config) (*S3Store, error) {
	if sc.Bucket == "" {
		return nil, errors.New("S3_BUCKET is required")
	}
	if sc.Region == "" {
		sc.Region = "us-east-1"
	}
	loadOpts := []func(*config.LoadOptions) error{
		config.WithRegion(sc.Region),
	}
	if sc.AccessKey != "" && sc.SecretKey != "" {
		loadOpts = append(loadOpts, config.WithCredentialsProvider(
			credentials.NewStaticCredentialsProvider(sc.AccessKey, sc.SecretKey, sc.SessionToken),
		))
	}
	if sc.Profile != "" {
		loadOpts = append(loadOpts, config.WithSharedConfigProfile(sc.Profile))
	}
	if sc.SharedCredentialsFile != "" {
		loadOpts = append(loadOpts, config.WithSharedCredentialsFiles([]string{sc.SharedCredentialsFile}))
	}
	if sc.SharedConfigFile != "" {
		loadOpts = append(loadOpts, config.WithSharedConfigFiles([]string{sc.SharedConfigFile}))
	}
	awsCfg, err := config.LoadDefaultConfig(ctx, loadOpts...)
	if err != nil {
		return nil, fmt.Errorf("aws config: %w", err)
	}
	client := s3.NewFromConfig(awsCfg, func(o *s3.Options) {
		if sc.Endpoint != "" {
			o.BaseEndpoint = aws.String(sc.Endpoint)
		}
		o.UsePathStyle = sc.PathStyle
	})
	return NewS3StoreWithClient(client, sc.Bucket, sc.Prefix), nil
}

func NewS3StoreWithClient(client s3API, bucket, prefix string) *S3Store {
	return &S3Store{client: client, bucket: bucket, prefix: strings.Trim(prefix, "/")}
}

func (s *S3Store) fullKey(key string) string {
	key = normalizeKey(key)
	if s.prefix == "" {
		return key
	}
	return s.prefix + "/" + key
}

func (s *S3Store) logicalKey(full string) string {
	full = normalizeKey(full)
	if s.prefix == "" {
		return full
	}
	return strings.TrimPrefix(full, s.prefix+"/")
}

func (s *S3Store) Get(ctx context.Context, key string) (io.ReadCloser, ObjectInfo, error) {
	rc, info, _, err := s.GetRange(ctx, key, "")
	return rc, info, err
}

// GetRange passes Range through to S3 GetObject so a byte slice does not
// download the whole object. contentRange is set for 206 responses.
func (s *S3Store) GetRange(ctx context.Context, key, byteRange string) (io.ReadCloser, ObjectInfo, string, error) {
	in := &s3.GetObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s.fullKey(key)),
	}
	if byteRange != "" {
		in.Range = aws.String(byteRange)
	}
	out, err := s.client.GetObject(ctx, in)
	if err != nil {
		if isS3NotFound(err) {
			return nil, ObjectInfo{}, "", errNotFound
		}
		if isS3InvalidRange(err) {
			info, headErr := s.Head(ctx, key)
			if headErr != nil {
				return nil, ObjectInfo{}, "", err
			}
			return nil, info, "", errUnsatisfiableRange
		}
		return nil, ObjectInfo{}, "", err
	}
	info := s.infoFromGet(key, out)
	cr := aws.ToString(out.ContentRange)
	if cr != "" {
		if _, _, total, ok := parseContentRange(cr); ok && total >= 0 {
			info.Size = total
		}
	}
	return out.Body, info, cr, nil
}

func (s *S3Store) Head(ctx context.Context, key string) (ObjectInfo, error) {
	out, err := s.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s.fullKey(key)),
	})
	if err != nil {
		if isS3NotFound(err) {
			return ObjectInfo{}, errNotFound
		}
		return ObjectInfo{}, err
	}
	info := ObjectInfo{Key: normalizeKey(key)}
	if out.ContentLength != nil {
		info.Size = *out.ContentLength
	}
	if out.ContentType != nil {
		info.ContentType = *out.ContentType
	}
	if out.CacheControl != nil {
		info.CacheControl = *out.CacheControl
	}
	info.SHA256 = metadataSHA256(out.Metadata)
	return info, nil
}

func (s *S3Store) Put(ctx context.Context, key string, r io.Reader, size int64, opts PutOpts) error {
	name := path.Base(normalizeKey(key))
	if opts.ContentType == "" {
		opts.ContentType = contentType(name)
	}
	if opts.CacheControl == "" {
		opts.CacheControl = cacheControl(name)
	}
	in := &s3.PutObjectInput{
		Bucket:       aws.String(s.bucket),
		Key:          aws.String(s.fullKey(key)),
		Body:         r,
		ContentType:  aws.String(opts.ContentType),
		CacheControl: aws.String(opts.CacheControl),
	}
	if size >= 0 {
		in.ContentLength = aws.Int64(size)
	}
	if opts.SHA256 != "" {
		in.Metadata = map[string]string{sha256Meta: opts.SHA256}
	}
	_, err := s.client.PutObject(ctx, in)
	return err
}

func (s *S3Store) Delete(ctx context.Context, key string) error {
	_, err := s.client.DeleteObject(ctx, &s3.DeleteObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s.fullKey(key)),
	})
	return err
}

func (s *S3Store) List(ctx context.Context, prefix string) ([]ObjectInfo, error) {
	p := s.fullKey(prefix)
	var out []ObjectInfo
	var token *string
	for {
		res, err := s.client.ListObjectsV2(ctx, &s3.ListObjectsV2Input{
			Bucket:            aws.String(s.bucket),
			Prefix:            aws.String(p),
			ContinuationToken: token,
		})
		if err != nil {
			return nil, err
		}
		for _, obj := range res.Contents {
			if obj.Key == nil {
				continue
			}
			key := s.logicalKey(*obj.Key)
			info := ObjectInfo{Key: key}
			if obj.Size != nil {
				info.Size = *obj.Size
			}
			name := path.Base(key)
			info.ContentType = contentType(name)
			info.CacheControl = cacheControl(name)
			out = append(out, info)
		}
		if res.IsTruncated == nil || !*res.IsTruncated {
			break
		}
		token = res.NextContinuationToken
	}
	return out, nil
}

func (s *S3Store) infoFromGet(key string, out *s3.GetObjectOutput) ObjectInfo {
	info := ObjectInfo{Key: normalizeKey(key)}
	if out.ContentLength != nil {
		info.Size = *out.ContentLength
	}
	if out.ContentType != nil {
		info.ContentType = *out.ContentType
	}
	if out.CacheControl != nil {
		info.CacheControl = *out.CacheControl
	}
	info.SHA256 = metadataSHA256(out.Metadata)
	return info
}

func metadataSHA256(meta map[string]string) string {
	if meta == nil {
		return ""
	}
	for k, v := range meta {
		if strings.EqualFold(k, sha256Meta) {
			return v
		}
	}
	return ""
}

func isS3InvalidRange(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errUnsatisfiableRange) {
		return true
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "InvalidRange", "InvalidRangeException":
			return true
		}
	}
	var httpErr interface{ HTTPStatusCode() int }
	if errors.As(err, &httpErr) && httpErr.HTTPStatusCode() == http.StatusRequestedRangeNotSatisfiable {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "invalidrange") ||
		strings.Contains(msg, "unsatisfiable range")
}

func isS3NotFound(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errNotFound) {
		return true
	}
	var nsk *types.NoSuchKey
	if errors.As(err, &nsk) {
		return true
	}
	var nf *types.NotFound
	if errors.As(err, &nf) {
		return true
	}
	var apiErr smithy.APIError
	if errors.As(err, &apiErr) {
		switch apiErr.ErrorCode() {
		case "NoSuchKey", "NotFound":
			return true
		}
	}
	var httpErr interface{ HTTPStatusCode() int }
	if errors.As(err, &httpErr) && httpErr.HTTPStatusCode() == 404 {
		return true
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "nosuchkey") ||
		strings.Contains(msg, "not found") ||
		strings.Contains(msg, "statuscode: 404")
}
