package server

import (
	"net/url"
	"strings"
)

const (
	defaultListPageSize = 50
	maxListPageSize     = 200
)

func parseListPageParams(q url.Values, defaultLimit, maxLimit int) (page, limit, offset int) {
	if defaultLimit <= 0 {
		defaultLimit = defaultListPageSize
	}
	if maxLimit <= 0 {
		maxLimit = maxListPageSize
	}
	rawLimit := strings.TrimSpace(q.Get("limit"))
	if rawLimit == "" {
		rawLimit = strings.TrimSpace(q.Get("size"))
	}
	limit = atoiDefault(rawLimit, defaultLimit)
	if limit <= 0 {
		limit = defaultLimit
	} else if limit > maxLimit {
		limit = maxLimit
	}
	if rawOff := strings.TrimSpace(q.Get("offset")); rawOff != "" && strings.TrimSpace(q.Get("page")) == "" {
		offset = atoiDefault(rawOff, 0)
		if offset < 0 {
			offset = 0
		}
		page = (offset / limit) + 1
		return page, limit, offset
	}
	page = atoiDefault(strings.TrimSpace(q.Get("page")), 1)
	if page < 1 {
		page = 1
	}
	offset = (page - 1) * limit
	return page, limit, offset
}
