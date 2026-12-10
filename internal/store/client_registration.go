package store

import (
	"context"
	"database/sql"
	"errors"
	"net/netip"
	"slices"
	"time"
)

type ClientIPConflict struct {
	IP, Name string
}

func (e *ClientIPConflict) Error() string { return e.IP + " already belongs to " + e.Name }

// checkClientIPs runs on the write transaction used to save an address. Preserve the existing
// rules for manually assigned IPs, but never let a registration overlap another client's rule.
func checkClientIPs(tx *sql.Tx, id int64, manual []string, registered netip.Addr) error {
	if len(manual) == 0 && !registered.IsValid() {
		return nil
	}
	rows, err := tx.Query(`SELECT name,ips,registered_ip FROM clients WHERE id<>?`, id)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		var name, ipJSON, otherRegistered string
		if err := rows.Scan(&name, &ipJSON, &otherRegistered); err != nil {
			return err
		}
		var otherManual []string
		unjs(ipJSON, &otherManual)
		if registered.IsValid() {
			if otherRegistered == registered.String() || slices.ContainsFunc(otherManual, func(s string) bool { return containsClientIP(s, registered) }) {
				return &ClientIPConflict{IP: registered.String(), Name: name}
			}
			continue
		}
		other, _ := netip.ParseAddr(otherRegistered)
		for _, ip := range manual {
			if slices.Contains(otherManual, ip) || (other.IsValid() && containsClientIP(ip, other)) {
				return &ClientIPConflict{IP: ip, Name: name}
			}
		}
	}
	return rows.Err()
}

func containsClientIP(rule string, ip netip.Addr) bool {
	if p, err := netip.ParsePrefix(rule); err == nil {
		if p.Addr().Is4In6() && ip.Is4() {
			ip = netip.AddrFrom16(ip.As16())
		}
		return p.Contains(ip)
	}
	a, err := netip.ParseAddr(rule)
	return err == nil && a.Unmap() == ip
}

// EffectiveIPs returns the addresses the resolver and forwarding engines should authorize.
func (c *Client) EffectiveIPs() []string {
	if c.RegisteredIP == "" || slices.Contains(c.IPs, c.RegisteredIP) {
		return c.IPs
	}
	return append(slices.Clone(c.IPs), c.RegisteredIP)
}

func (c *Client) Expired() bool {
	expires, err := time.ParseInLocation("2006-01-02", c.Expires, time.Local)
	return err == nil && time.Now().After(expires.Add(24*time.Hour))
}

// SetClientInvite replaces any unredeemed invite. The current browser keeps working until
// the new invite is redeemed, so an administrator can hand off registration without downtime.
func (d *DB) SetClientInvite(id int64, secret string, expiry time.Time) error {
	res, err := d.W.Exec(`UPDATE clients SET registration_invite_hash=?,registration_invite_expires=? WHERE id=?`, Hash(secret), expiry.Unix(), id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

func (d *DB) RevokeClientRegistration(id int64) error {
	res, err := d.W.Exec(`UPDATE clients SET registration_invite_hash='',registration_invite_expires=0,registration_key_hash='',registration_key_expires=0,registered_ip='' WHERE id=?`, id)
	if err != nil {
		return err
	}
	n, err := res.RowsAffected()
	if err == nil && n == 0 {
		return ErrNotFound
	}
	return err
}

func (d *DB) ClientRegistration(key string) (*Client, error) {
	c, err := scanClient(d.R.QueryRow(`SELECT `+clientCols+` FROM clients WHERE registration_key_hash<>'' AND registration_key_hash=? AND registration_key_expires>?`, Hash(key), now()))
	if errors.Is(err, sql.ErrNoRows) || (err == nil && (!c.Enabled || c.Expired())) {
		return nil, ErrNotFound
	}
	return c, err
}

// RegisterClientIP consumes an invite or uses the current browser key. The token check,
// conflict check and IP change are serialized with admin edits and other registrations.
func (d *DB) RegisterClientIP(ctx context.Context, invite, key string, keyExpiry time.Time, ip netip.Addr) (client *Client, changed bool, err error) {
	if !ip.IsValid() {
		return nil, false, errors.New("invalid registration IP")
	}
	ip = ip.Unmap()
	err = d.Tx(ctx, func(tx *sql.Tx) error {
		query := `SELECT ` + clientCols + ` FROM clients WHERE registration_key_hash<>'' AND registration_key_hash=? AND registration_key_expires>?`
		secret := key
		if invite != "" {
			query = `SELECT ` + clientCols + ` FROM clients WHERE registration_invite_hash<>'' AND registration_invite_hash=? AND registration_invite_expires>?`
			secret = invite
		}
		var e error
		client, e = scanClient(tx.QueryRow(query, Hash(secret), now()))
		if errors.Is(e, sql.ErrNoRows) || (e == nil && (!client.Enabled || client.Expired())) {
			return ErrNotFound
		}
		if e != nil {
			return e
		}
		changed = client.RegisteredIP != ip.String()
		if changed {
			if err := checkClientIPs(tx, client.ID, nil, ip); err != nil {
				return err
			}
		}
		if invite != "" {
			_, e = tx.Exec(`UPDATE clients SET registration_invite_hash='',registration_invite_expires=0,registration_key_hash=?,registration_key_expires=?,registered_ip=? WHERE id=?`, Hash(key), keyExpiry.Unix(), ip.String(), client.ID)
		} else if changed {
			_, e = tx.Exec(`UPDATE clients SET registered_ip=? WHERE id=?`, ip.String(), client.ID)
		}
		client.RegisteredIP = ip.String()
		return e
	})
	return client, changed, err
}
