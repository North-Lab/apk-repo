package main

import (
	"errors"
	"strconv"
	"strings"
)

var errUnsatisfiableRange = errors.New("unsatisfiable range")

// parseSingleByteRange parses one RFC 9110 bytes range against size.
// start and end are inclusive. Multi-range headers are rejected.
func parseSingleByteRange(header string, size int64) (start, end int64, err error) {
	header = strings.TrimSpace(header)
	spec, ok := strings.CutPrefix(header, "bytes=")
	if !ok {
		spec, ok = strings.CutPrefix(strings.ToLower(header), "bytes=")
		if !ok {
			return 0, 0, errUnsatisfiableRange
		}
	}
	if spec == "" || strings.Contains(spec, ",") {
		return 0, 0, errUnsatisfiableRange
	}
	startStr, endStr, ok := strings.Cut(spec, "-")
	if !ok {
		return 0, 0, errUnsatisfiableRange
	}
	startStr = strings.TrimSpace(startStr)
	endStr = strings.TrimSpace(endStr)

	if startStr == "" {
		suffix, convErr := strconv.ParseInt(endStr, 10, 64)
		if convErr != nil || suffix < 0 {
			return 0, 0, errUnsatisfiableRange
		}
		if suffix == 0 || size == 0 {
			return 0, 0, errUnsatisfiableRange
		}
		if suffix > size {
			suffix = size
		}
		return size - suffix, size - 1, nil
	}

	start, convErr := strconv.ParseInt(startStr, 10, 64)
	if convErr != nil || start < 0 {
		return 0, 0, errUnsatisfiableRange
	}
	if size == 0 || start >= size {
		return 0, 0, errUnsatisfiableRange
	}
	if endStr == "" {
		return start, size - 1, nil
	}
	end, convErr = strconv.ParseInt(endStr, 10, 64)
	if convErr != nil || end < 0 || end < start {
		return 0, 0, errUnsatisfiableRange
	}
	if end >= size {
		end = size - 1
	}
	return start, end, nil
}

// parseContentRange parses S3/HTTP Content-Range values like "bytes 0-0/123".
// total is -1 when the server sent "*".
func parseContentRange(v string) (start, end, total int64, ok bool) {
	v = strings.TrimSpace(v)
	unit, rest, found := strings.Cut(v, " ")
	if !found || !strings.EqualFold(unit, "bytes") {
		return 0, 0, 0, false
	}
	span, tot, found := strings.Cut(rest, "/")
	if !found {
		return 0, 0, 0, false
	}
	startStr, endStr, found := strings.Cut(span, "-")
	if !found {
		return 0, 0, 0, false
	}
	var err error
	start, err = strconv.ParseInt(startStr, 10, 64)
	if err != nil {
		return 0, 0, 0, false
	}
	end, err = strconv.ParseInt(endStr, 10, 64)
	if err != nil {
		return 0, 0, 0, false
	}
	if tot == "*" {
		return start, end, -1, true
	}
	total, err = strconv.ParseInt(tot, 10, 64)
	if err != nil {
		return 0, 0, 0, false
	}
	return start, end, total, true
}

func contentRangeHeader(start, end, total int64) string {
	return "bytes " + strconv.FormatInt(start, 10) + "-" + strconv.FormatInt(end, 10) + "/" + strconv.FormatInt(total, 10)
}
