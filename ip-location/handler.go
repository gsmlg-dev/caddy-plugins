// Package ip_location enriches Caddy requests using a local MaxMind database.
package ip_location

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"

	"github.com/caddyserver/caddy/v2"
	"github.com/caddyserver/caddy/v2/modules/caddyhttp"
	"github.com/oschwald/maxminddb-golang/v2"
)

// Handler publishes the resolved client IP and its location as request variables.
type Handler struct {
	// MMDB selects a local City or Country database. Omit it to use the global app.
	MMDB string `json:"mmdb,omitempty"`

	db *database
}

func (*Handler) CaddyModule() caddy.ModuleInfo {
	return caddy.ModuleInfo{
		ID:  "http.handlers.ip_location",
		New: func() caddy.Module { return new(Handler) },
	}
}

func (h *Handler) Provision(ctx caddy.Context) error {
	if h.MMDB == "" {
		app, err := ctx.AppIfConfigured("ip_location")
		if errors.Is(err, caddy.ErrNotConfigured) {
			return fmt.Errorf("ip_location: configure the global ip_location app or specify a local MMDB path: %w", err)
		}
		if err != nil {
			return err
		}
		h.db = &app.(*App).db
		return nil
	}
	reader, err := maxminddb.Open(h.MMDB)
	if err != nil {
		return fmt.Errorf("ip_location: open MMDB %q: %w", h.MMDB, err)
	}
	h.db = &database{reader: reader}
	return nil
}

func (h *Handler) Cleanup() error {
	if h.MMDB != "" && h.db != nil {
		return h.db.close()
	}
	return nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request, next caddyhttp.Handler) error {
	ctx := r.Context()
	source, _ := caddyhttp.GetVar(ctx, caddyhttp.ClientIPVarKey).(string)
	ip, parseErr := netip.ParseAddr(source)
	var record location
	var err error
	if parseErr == nil {
		ip = ip.Unmap()
		source = ip.String()
		record, err = h.db.lookup(ip)
	} else {
		source = ""
	}
	record.setVars(ctx, source)
	if err != nil {
		return fmt.Errorf("ip_location: MMDB lookup: %w", err)
	}
	return next.ServeHTTP(w, r)
}

type place struct {
	ISOCode string `maxminddb:"iso_code"`
	Names   struct {
		English string `maxminddb:"en"`
	} `maxminddb:"names"`
}

type location struct {
	City         place   `maxminddb:"city"`
	Country      place   `maxminddb:"country"`
	Subdivisions []place `maxminddb:"subdivisions"`
	Continent    struct {
		Code string `maxminddb:"code"`
	} `maxminddb:"continent"`
	Location struct {
		Latitude  *float64 `maxminddb:"latitude"`
		Longitude *float64 `maxminddb:"longitude"`
	} `maxminddb:"location"`
}

func (record location) setVars(ctx context.Context, ip string) {
	set := func(field, value string) {
		key := "ip_location." + field
		if value != "" {
			caddyhttp.SetVar(ctx, key, value)
		} else if caddyhttp.GetVar(ctx, key) != nil {
			// A second ip_location handler may use a less detailed database.
			caddyhttp.SetVar(ctx, key, nil)
		}
	}
	set("ip", ip)
	set("country_code", record.Country.ISOCode)
	set("country", record.Country.Names.English)
	set("continent_code", record.Continent.Code)
	set("city", record.City.Names.English)
	var subdivision string
	if len(record.Subdivisions) > 0 {
		subdivision = record.Subdivisions[0].ISOCode
	}
	set("subdivision_code", subdivision)
	set("latitude", coordinate(record.Location.Latitude))
	set("longitude", coordinate(record.Location.Longitude))
}

func coordinate(value *float64) string {
	if value == nil {
		return ""
	}
	return strconv.FormatFloat(*value, 'f', -1, 64)
}

var (
	_ caddy.Provisioner           = (*Handler)(nil)
	_ caddy.CleanerUpper          = (*Handler)(nil)
	_ caddyhttp.MiddlewareHandler = (*Handler)(nil)
)
