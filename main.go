package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	osuser "os/user"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/GehirnInc/crypt/sha512_crypt"
	"github.com/charmbracelet/bubbles/help"
	"github.com/charmbracelet/bubbles/key"
	"github.com/charmbracelet/bubbles/list"
	"github.com/charmbracelet/bubbles/spinner"
	"github.com/charmbracelet/bubbles/table"
	"github.com/charmbracelet/bubbles/textinput"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
	"github.com/jackc/pgx/v5/stdlib"
)

// Self-contained Mail Admin TUI.
//
// What it does directly, without shell scripts:
// - Connects to PostgreSQL
// - Manages tables: virtual_domains, virtual_users, virtual_aliases
// - Hashes passwords as Dovecot-compatible SHA512-CRYPT
// - Creates Maildir structure under /var/vmail by default
// - Supports:
//   add/list/delete domains
//   add/list/show/rename/disable/enable/delete users
//   set passwords
//   add/list/delete aliases
//   add catch-all aliases
//
// Assumptions:
// - PostgreSQL schema matches the one you already created.
// - Dovecot uses SHA512-CRYPT passwords.
// - virtual_users.mailbox stores paths like: domain/user
// - Mail storage root defaults to /var/vmail
// - vmail uid/gid defaults to 5000/5000
//
// Configuration sources, in priority order:
// - existing process environment
// - /etc/mailctl/mailctl.conf
// - .env next to the binary
//
// Supported keys:
//   MAIL_DB_HOST=127.0.0.1
//   MAIL_DB_PORT=5432
//   MAIL_DB_NAME=mailserver
//   MAIL_DB_USER=mailuser
//   MAIL_DB_PASSWORD=...
//   MAIL_VMAIL_ROOT=/var/vmail
//   MAIL_VMAIL_UID=5000
//   MAIL_VMAIL_GID=5000
//   MAIL_MX_HOST=mail.example.com
//   MAIL_DKIM_SELECTOR=mail2026
//   MAIL_DKIM_BITS=2048
//   MAIL_DKIM_KEYS_ROOT=/etc/opendkim/keys
//   MAIL_DKIM_KEY_TABLE=/etc/opendkim/KeyTable
//   MAIL_DKIM_SIGNING_TABLE=/etc/opendkim/SigningTable
//   MAIL_DKIM_TRUSTED_HOSTS_FILE=/etc/opendkim/TrustedHosts
//   MAIL_DKIM_USER=opendkim
//   MAIL_DKIM_GROUP=opendkim
//   MAIL_DKIM_RELOAD_CMD=systemctl reload opendkim
//   MAIL_DNS_SPF=v=spf1 mx -all
//   MAIL_DNS_DMARC=v=DMARC1; p=none; adkim=s; aspf=s
//
// Build:
//   go mod init mail-admin-tui
//   go get github.com/charmbracelet/bubbletea
//   go get github.com/charmbracelet/bubbles/... github.com/charmbracelet/lipgloss
//   go get github.com/jackc/pgx/v5/stdlib
//   go get github.com/GehirnInc/crypt github.com/GehirnInc/crypt/sha512_crypt
//   go build -o mail-admin-tui
//
// Run:
//   ./mail-admin-tui

var _ = stdlib.GetDefaultDriver()

type Config struct {
	DBHost           string
	DBPort           string
	DBName           string
	DBUser           string
	DBPass           string
	VmailRoot        string
	VmailUID         int
	VmailGID         int
	MXHost           string
	DKIMSelector     string
	DKIMBits         int
	DKIMKeysRoot     string
	DKIMKeyTable     string
	DKIMSigningTable string
	DKIMTrustedHosts string
	DKIMUser         string
	DKIMGroup        string
	DKIMReloadCmd    string
	DNSSPF           string
	DNSDMARC         string
}

func loadConfig() (Config, error) {
	if err := loadSystemConfig(); err != nil {
		return Config{}, err
	}
	if err := loadDotEnvFromExecutableDir(); err != nil {
		return Config{}, err
	}

	return Config{
		DBHost:           envOr("MAIL_DB_HOST", "127.0.0.1"),
		DBPort:           envOr("MAIL_DB_PORT", "5432"),
		DBName:           envOr("MAIL_DB_NAME", "mailserver"),
		DBUser:           envOr("MAIL_DB_USER", "mailuser"),
		DBPass:           envOr("MAIL_DB_PASSWORD", ""),
		VmailRoot:        envOr("MAIL_VMAIL_ROOT", "/var/vmail"),
		VmailUID:         envOrInt("MAIL_VMAIL_UID", 5000),
		VmailGID:         envOrInt("MAIL_VMAIL_GID", 5000),
		MXHost:           envOr("MAIL_MX_HOST", ""),
		DKIMSelector:     envOr("MAIL_DKIM_SELECTOR", "mail2026"),
		DKIMBits:         envOrInt("MAIL_DKIM_BITS", 2048),
		DKIMKeysRoot:     envOr("MAIL_DKIM_KEYS_ROOT", "/etc/opendkim/keys"),
		DKIMKeyTable:     envOr("MAIL_DKIM_KEY_TABLE", "/etc/opendkim/KeyTable"),
		DKIMSigningTable: envOr("MAIL_DKIM_SIGNING_TABLE", "/etc/opendkim/SigningTable"),
		DKIMTrustedHosts: envOr("MAIL_DKIM_TRUSTED_HOSTS_FILE", "/etc/opendkim/TrustedHosts"),
		DKIMUser:         envOr("MAIL_DKIM_USER", "opendkim"),
		DKIMGroup:        envOr("MAIL_DKIM_GROUP", "opendkim"),
		DKIMReloadCmd:    envOr("MAIL_DKIM_RELOAD_CMD", "systemctl reload opendkim"),
		DNSSPF:           envOr("MAIL_DNS_SPF", "v=spf1 mx -all"),
		DNSDMARC:         envOr("MAIL_DNS_DMARC", "v=DMARC1; p=none; adkim=s; aspf=s"),
	}, nil
}

func loadSystemConfig() error {
	return loadEnvFile("/etc/mailctl/mailctl.conf")
}

func loadDotEnvFromExecutableDir() error {
	execPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}

	envPath := filepath.Join(filepath.Dir(execPath), ".env")
	return loadEnvFile(envPath)
}

func loadEnvFile(path string) error {
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open %s: %w", path, err)
	}
	defer file.Close()

	scanner := bufio.NewScanner(file)
	for lineNo := 1; scanner.Scan(); lineNo++ {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "export ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "export "))
		}

		key, value, err := parseDotEnvLine(line)
		if err != nil {
			return fmt.Errorf("parse %s:%d: %w", path, lineNo, err)
		}
		if key == "" || os.Getenv(key) != "" {
			continue
		}
		if err := os.Setenv(key, value); err != nil {
			return fmt.Errorf("set %s from %s: %w", key, path, err)
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read %s: %w", path, err)
	}

	return nil
}

func parseDotEnvLine(line string) (string, string, error) {
	key, value, ok := strings.Cut(line, "=")
	if !ok {
		return "", "", fmt.Errorf("invalid line: missing '='")
	}

	key = strings.TrimSpace(key)
	if key == "" {
		return "", "", fmt.Errorf("invalid line: empty key")
	}

	value = strings.TrimSpace(value)
	if value == "" {
		return key, "", nil
	}

	if strings.HasPrefix(value, "'") || strings.HasPrefix(value, "\"") {
		quote := value[:1]
		if !strings.HasSuffix(value, quote) || len(value) < 2 {
			return "", "", fmt.Errorf("invalid quoted value for %s", key)
		}
		value = value[1 : len(value)-1]
	}

	return key, value, nil
}

func envOr(key, fallback string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return fallback
}

func envOrInt(key string, fallback int) int {
	v := strings.TrimSpace(os.Getenv(key))
	if v == "" {
		return fallback
	}
	var n int
	_, err := fmt.Sscanf(v, "%d", &n)
	if err != nil {
		return fallback
	}
	return n
}

type App struct {
	db  *sql.DB
	cfg Config
}

func newApp(ctx context.Context, cfg Config) (*App, error) {
	dsn := fmt.Sprintf("host=%s port=%s dbname=%s user=%s password=%s sslmode=disable", cfg.DBHost, cfg.DBPort, cfg.DBName, cfg.DBUser, cfg.DBPass)
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	if err := db.PingContext(ctx); err != nil {
		return nil, err
	}
	return &App{db: db, cfg: cfg}, nil
}

func (a *App) Close() error {
	if a.db != nil {
		return a.db.Close()
	}
	return nil
}

type Domain struct {
	ID     int
	Name   string
	Active bool
}

type User struct {
	ID       int
	DomainID int
	Domain   string
	Email    string
	Mailbox  string
	Active   bool
	Maildir  string
	Exists   bool
}

type Alias struct {
	ID          int
	DomainID    int
	Domain      string
	Source      string
	Destination string
	Active      bool
}

type DomainDNS struct {
	Domain           string
	Selector         string
	MXHost           string
	PrivateKeyPath   string
	PublicDNSPath    string
	KeyTableLine     string
	SigningTableLine string
	TrustedHosts     []string
	MXRecord         string
	SPFRecord        string
	DKIMRecord       string
	DMARCRecord      string
}

func (d DomainDNS) LogString() string {
	return strings.Join([]string{
		fmt.Sprintf("Domain: %s", d.Domain),
		fmt.Sprintf("DKIM selector: %s", d.Selector),
		fmt.Sprintf("Private key: %s", d.PrivateKeyPath),
		fmt.Sprintf("DNS export file: %s", d.PublicDNSPath),
		"",
		"DNS records:",
		d.MXRecord,
		d.SPFRecord,
		d.DKIMRecord,
		d.DMARCRecord,
		"",
		"OpenDKIM mappings:",
		d.KeyTableLine,
		d.SigningTableLine,
		"",
		"Trusted hosts:",
		strings.Join(d.TrustedHosts, "\n"),
	}, "\n")
}

func (a *App) findDomain(ctx context.Context, domain string) (Domain, bool, error) {
	domain = normalizeDomain(domain)
	var d Domain
	err := a.db.QueryRowContext(ctx, `
		SELECT id, name, active
		FROM virtual_domains
		WHERE name = $1
	`, domain).Scan(&d.ID, &d.Name, &d.Active)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Domain{}, false, nil
		}
		return Domain{}, false, err
	}
	return d, true, nil
}

func (a *App) requireActiveDomain(ctx context.Context, domain string) (Domain, error) {
	d, found, err := a.findDomain(ctx, domain)
	if err != nil {
		return Domain{}, err
	}
	if !found {
		return Domain{}, fmt.Errorf("domain not found: %s", normalizeDomain(domain))
	}
	if !d.Active {
		return Domain{}, fmt.Errorf("domain is inactive: %s", d.Name)
	}
	return d, nil
}

func (a *App) userExists(ctx context.Context, email string) (bool, error) {
	email = normalizeEmail(email)
	var exists bool
	err := a.db.QueryRowContext(ctx, `
		SELECT EXISTS(
			SELECT 1
			FROM virtual_users
			WHERE email = $1
		)
	`, email).Scan(&exists)
	if err != nil {
		return false, err
	}
	return exists, nil
}

func (a *App) AddDomain(ctx context.Context, domain string) error {
	domain = normalizeDomain(domain)
	if err := validateDomain(domain); err != nil {
		return err
	}
	res, err := a.db.ExecContext(ctx, `
		INSERT INTO virtual_domains (name, active)
		VALUES ($1, true)
		ON CONFLICT (name) DO NOTHING
	`, domain)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("domain already exists: %s", domain)
	}
	return nil
}

func (a *App) DeleteDomain(ctx context.Context, domain string) error {
	domain = normalizeDomain(domain)
	if err := validateDomain(domain); err != nil {
		return err
	}
	res, err := a.db.ExecContext(ctx, `DELETE FROM virtual_domains WHERE name = $1`, domain)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("domain not found: %s", domain)
	}
	return nil
}

func (a *App) ListDomains(ctx context.Context) ([]Domain, error) {
	rows, err := a.db.QueryContext(ctx, `SELECT id, name, active FROM virtual_domains ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Domain
	for rows.Next() {
		var d Domain
		if err := rows.Scan(&d.ID, &d.Name, &d.Active); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func selectorKey(selector, domain string) string {
	return fmt.Sprintf("%s._domainkey.%s", selector, domain)
}

func normalizeSelector(selector string) string {
	return strings.ToLower(strings.TrimSpace(selector))
}

func validateSelector(selector string) error {
	selector = normalizeSelector(selector)
	if selector == "" {
		return errors.New("dkim selector is required")
	}
	for i, r := range selector {
		isLower := r >= 'a' && r <= 'z'
		isDigit := r >= '0' && r <= '9'
		if !isLower && !isDigit && r != '-' && r != '_' {
			return fmt.Errorf("invalid dkim selector: %s", selector)
		}
		if i == 0 && (r == '-' || r == '_') {
			return fmt.Errorf("invalid dkim selector: %s", selector)
		}
	}
	return nil
}

func parseNumericID(name, raw string) (int, error) {
	id, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("parse %s id %q: %w", name, raw, err)
	}
	return id, nil
}

func lookupUserAndGroup(userName, groupName string) (int, int, error) {
	u, err := osuser.Lookup(strings.TrimSpace(userName))
	if err != nil {
		return 0, 0, fmt.Errorf("lookup user %q: %w", userName, err)
	}
	uid, err := parseNumericID("user", u.Uid)
	if err != nil {
		return 0, 0, err
	}
	groupID := u.Gid
	if strings.TrimSpace(groupName) != "" {
		g, err := osuser.LookupGroup(strings.TrimSpace(groupName))
		if err != nil {
			return 0, 0, fmt.Errorf("lookup group %q: %w", groupName, err)
		}
		groupID = g.Gid
	}
	gid, err := parseNumericID("group", groupID)
	if err != nil {
		return 0, 0, err
	}
	return uid, gid, nil
}

func writeTextFile(path string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return err
	}
	return os.WriteFile(path, data, perm)
}

func readTextFileIfExists(path string) (string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", nil
		}
		return "", err
	}
	return string(data), nil
}

func upsertTableLine(path, key, value string, perm os.FileMode) error {
	existing, err := readTextFileIfExists(path)
	if err != nil {
		return err
	}
	newLine := fmt.Sprintf("%s %s", key, value)
	lines := []string{}
	if existing != "" {
		lines = strings.Split(strings.TrimRight(existing, "\n"), "\n")
	}
	out := make([]string, 0, len(lines)+1)
	found := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			out = append(out, line)
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) > 0 && fields[0] == key {
			if !found {
				out = append(out, newLine)
				found = true
			}
			continue
		}
		out = append(out, line)
	}
	if !found {
		out = append(out, newLine)
	}
	return writeTextFile(path, []byte(strings.Join(out, "\n")+"\n"), perm)
}

func removeTableLine(path, key string, perm os.FileMode) error {
	existing, err := readTextFileIfExists(path)
	if err != nil {
		return err
	}
	if existing == "" {
		return nil
	}
	lines := strings.Split(strings.TrimRight(existing, "\n"), "\n")
	out := make([]string, 0, len(lines))
	removed := false
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			out = append(out, line)
			continue
		}
		fields := strings.Fields(trimmed)
		if len(fields) > 0 && fields[0] == key {
			removed = true
			continue
		}
		out = append(out, line)
	}
	if !removed {
		return nil
	}
	data := []byte{}
	if len(out) > 0 {
		data = []byte(strings.Join(out, "\n") + "\n")
	}
	return writeTextFile(path, data, perm)
}

func ensurePlainLines(path string, perm os.FileMode, values []string) error {
	existing, err := readTextFileIfExists(path)
	if err != nil {
		return err
	}
	lines := []string{}
	if existing != "" {
		lines = strings.Split(strings.TrimRight(existing, "\n"), "\n")
	}
	seen := map[string]bool{}
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		seen[trimmed] = true
	}
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" || seen[value] {
			continue
		}
		lines = append(lines, value)
		seen[value] = true
	}
	if len(lines) == 0 {
		return writeTextFile(path, []byte(""), perm)
	}
	return writeTextFile(path, []byte(strings.Join(lines, "\n")+"\n"), perm)
}

func generateDKIMKeyPair(bits int) ([]byte, string, error) {
	privateKey, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, "", err
	}
	privatePEM := pem.EncodeToMemory(&pem.Block{
		Type:  "RSA PRIVATE KEY",
		Bytes: x509.MarshalPKCS1PrivateKey(privateKey),
	})
	publicDER, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return nil, "", err
	}
	return privatePEM, base64.StdEncoding.EncodeToString(publicDER), nil
}

func writeDKIMDNSExport(path string, dns DomainDNS) error {
	return writeTextFile(path, []byte(dns.DKIMRecord+"\n"), 0644)
}

func parsePrivateKeyPEM(data []byte) (*rsa.PrivateKey, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("decode private key pem: no pem block found")
	}
	if block.Type == "RSA PRIVATE KEY" {
		return x509.ParsePKCS1PrivateKey(block.Bytes)
	}
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	privateKey, ok := key.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("private key is not rsa")
	}
	return privateKey, nil
}

func encodePublicKeyDKIM(privateKey *rsa.PrivateKey) (string, error) {
	publicDER, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(publicDER), nil
}

func (a *App) dkimKeyPaths(domain string) (string, string, string) {
	selector := normalizeSelector(a.cfg.DKIMSelector)
	keyDir := filepath.Join(a.cfg.DKIMKeysRoot, domain)
	privatePath := filepath.Join(keyDir, selector+".private")
	txtPath := filepath.Join(keyDir, selector+".txt")
	return keyDir, privatePath, txtPath
}

func (a *App) validateDKIMConfig() error {
	if err := validateDomain(a.cfg.MXHost); err != nil {
		return fmt.Errorf("invalid MAIL_MX_HOST: %w", err)
	}
	if err := validateSelector(a.cfg.DKIMSelector); err != nil {
		return err
	}
	if a.cfg.DKIMBits < 1024 {
		return fmt.Errorf("MAIL_DKIM_BITS must be at least 1024")
	}
	if strings.TrimSpace(a.cfg.DKIMKeysRoot) == "" {
		return errors.New("MAIL_DKIM_KEYS_ROOT is required")
	}
	if strings.TrimSpace(a.cfg.DKIMKeyTable) == "" {
		return errors.New("MAIL_DKIM_KEY_TABLE is required")
	}
	if strings.TrimSpace(a.cfg.DKIMSigningTable) == "" {
		return errors.New("MAIL_DKIM_SIGNING_TABLE is required")
	}
	if strings.TrimSpace(a.cfg.DKIMTrustedHosts) == "" {
		return errors.New("MAIL_DKIM_TRUSTED_HOSTS_FILE is required")
	}
	if strings.TrimSpace(a.cfg.DKIMUser) == "" {
		return errors.New("MAIL_DKIM_USER is required")
	}
	return nil
}

func (a *App) buildDomainDNS(domain, publicKey string) (DomainDNS, error) {
	domain = normalizeDomain(domain)
	if err := validateDomain(domain); err != nil {
		return DomainDNS{}, err
	}
	if err := a.validateDKIMConfig(); err != nil {
		return DomainDNS{}, err
	}
	selector := normalizeSelector(a.cfg.DKIMSelector)
	keyName := selectorKey(selector, domain)
	_, privatePath, txtPath := a.dkimKeyPaths(domain)
	return DomainDNS{
		Domain:           domain,
		Selector:         selector,
		MXHost:           normalizeDomain(a.cfg.MXHost),
		PrivateKeyPath:   privatePath,
		PublicDNSPath:    txtPath,
		KeyTableLine:     fmt.Sprintf("%s %s:%s:%s", keyName, domain, selector, privatePath),
		SigningTableLine: fmt.Sprintf("*@%s %s", domain, keyName),
		TrustedHosts:     []string{"127.0.0.1", "localhost", normalizeDomain(a.cfg.MXHost)},
		MXRecord:         fmt.Sprintf("%s. IN MX 10 %s.", domain, normalizeDomain(a.cfg.MXHost)),
		SPFRecord:        fmt.Sprintf("%s. IN TXT %q", domain, a.cfg.DNSSPF),
		DKIMRecord:       fmt.Sprintf("%s. IN TXT %q", keyName, fmt.Sprintf("v=DKIM1; k=rsa; p=%s", publicKey)),
		DMARCRecord:      fmt.Sprintf("_dmarc.%s. IN TXT %q", domain, a.cfg.DNSDMARC),
	}, nil
}

func (a *App) chownDKIMPaths(paths ...string) error {
	uid, gid, err := lookupUserAndGroup(a.cfg.DKIMUser, a.cfg.DKIMGroup)
	if err != nil {
		return err
	}
	for _, path := range paths {
		if err := os.Chown(path, uid, gid); err != nil {
			return err
		}
	}
	return nil
}

func (a *App) reloadOpenDKIM(ctx context.Context) error {
	command := strings.TrimSpace(a.cfg.DKIMReloadCmd)
	if command == "" {
		return nil
	}
	cmd := exec.CommandContext(ctx, "sh", "-c", command)
	output, err := cmd.CombinedOutput()
	if err != nil {
		if strings.TrimSpace(string(output)) != "" {
			return fmt.Errorf("reload opendkim: %w: %s", err, strings.TrimSpace(string(output)))
		}
		return fmt.Errorf("reload opendkim: %w", err)
	}
	return nil
}

func (a *App) ensureDomainDKIM(ctx context.Context, domain string) (DomainDNS, error) {
	domain = normalizeDomain(domain)
	if err := a.validateDKIMConfig(); err != nil {
		return DomainDNS{}, err
	}
	keyDir, privatePath, txtPath := a.dkimKeyPaths(domain)
	if err := os.MkdirAll(keyDir, 0750); err != nil {
		return DomainDNS{}, err
	}

	privatePEM, publicKey, err := generateDKIMKeyPair(a.cfg.DKIMBits)
	if err != nil {
		return DomainDNS{}, err
	}
	dns, err := a.buildDomainDNS(domain, publicKey)
	if err != nil {
		return DomainDNS{}, err
	}

	if err := writeTextFile(privatePath, privatePEM, 0600); err != nil {
		return DomainDNS{}, err
	}
	if err := writeDKIMDNSExport(txtPath, dns); err != nil {
		return DomainDNS{}, err
	}
	if err := a.chownDKIMPaths(keyDir, privatePath, txtPath); err != nil {
		return DomainDNS{}, err
	}
	if err := upsertTableLine(a.cfg.DKIMKeyTable, selectorKey(dns.Selector, domain), fmt.Sprintf("%s:%s:%s", domain, dns.Selector, privatePath), 0644); err != nil {
		return DomainDNS{}, err
	}
	if err := upsertTableLine(a.cfg.DKIMSigningTable, fmt.Sprintf("*@%s", domain), selectorKey(dns.Selector, domain), 0644); err != nil {
		return DomainDNS{}, err
	}
	if err := ensurePlainLines(a.cfg.DKIMTrustedHosts, 0644, dns.TrustedHosts); err != nil {
		return DomainDNS{}, err
	}
	if err := a.reloadOpenDKIM(ctx); err != nil {
		return DomainDNS{}, err
	}
	return dns, nil
}

func (a *App) cleanupDomainDKIM(ctx context.Context, domain string) error {
	domain = normalizeDomain(domain)
	if err := validateDomain(domain); err != nil {
		return err
	}
	if err := validateSelector(a.cfg.DKIMSelector); err != nil {
		return err
	}
	if strings.TrimSpace(a.cfg.DKIMKeysRoot) == "" {
		return errors.New("MAIL_DKIM_KEYS_ROOT is required")
	}
	if strings.TrimSpace(a.cfg.DKIMKeyTable) == "" {
		return errors.New("MAIL_DKIM_KEY_TABLE is required")
	}
	if strings.TrimSpace(a.cfg.DKIMSigningTable) == "" {
		return errors.New("MAIL_DKIM_SIGNING_TABLE is required")
	}

	selector := normalizeSelector(a.cfg.DKIMSelector)
	keyDir, _, _ := a.dkimKeyPaths(domain)
	if err := removeTableLine(a.cfg.DKIMKeyTable, selectorKey(selector, domain), 0644); err != nil {
		return err
	}
	if err := removeTableLine(a.cfg.DKIMSigningTable, fmt.Sprintf("*@%s", domain), 0644); err != nil {
		return err
	}
	if err := os.RemoveAll(keyDir); err != nil {
		return err
	}
	if err := a.reloadOpenDKIM(ctx); err != nil {
		return err
	}
	return nil
}

func (a *App) DomainDNS(ctx context.Context, domain string) (DomainDNS, error) {
	domain = normalizeDomain(domain)
	if _, found, err := a.findDomain(ctx, domain); err != nil {
		return DomainDNS{}, err
	} else if !found {
		return DomainDNS{}, fmt.Errorf("domain not found: %s", domain)
	}
	_, privatePath, _ := a.dkimKeyPaths(domain)
	privatePEM, err := os.ReadFile(privatePath)
	if err != nil {
		return DomainDNS{}, fmt.Errorf("read dkim private key %s: %w", privatePath, err)
	}
	privateKey, err := parsePrivateKeyPEM(privatePEM)
	if err != nil {
		return DomainDNS{}, err
	}
	publicKey, err := encodePublicKeyDKIM(privateKey)
	if err != nil {
		return DomainDNS{}, err
	}
	dns, err := a.buildDomainDNS(domain, publicKey)
	if err != nil {
		return DomainDNS{}, err
	}
	if err := writeDKIMDNSExport(dns.PublicDNSPath, dns); err != nil {
		return DomainDNS{}, err
	}
	return dns, nil
}

func provisionDomain(ctx context.Context, app *App, domain string) (string, error) {
	domain = normalizeDomain(domain)
	if err := app.validateDKIMConfig(); err != nil {
		return "", err
	}
	if err := app.AddDomain(ctx, domain); err != nil {
		return "", err
	}

	dns, err := app.ensureDomainDKIM(ctx, domain)
	if err != nil {
		return fmt.Sprintf(
			"Added domain: %s\nWarning: domain was created in DB, but DKIM provisioning failed: %v",
			domain,
			err,
		), nil
	}

	return fmt.Sprintf("Added domain: %s\n\n%s", domain, dns.LogString()), nil
}

func deleteDomainAndCleanup(ctx context.Context, app *App, domain string) (string, error) {
	domain = normalizeDomain(domain)
	if err := app.DeleteDomain(ctx, domain); err != nil {
		return "", err
	}
	if err := app.cleanupDomainDKIM(ctx, domain); err != nil {
		return fmt.Sprintf(
			"Deleted domain: %s\nWarning: domain was removed from DB, but DKIM cleanup failed: %v",
			domain,
			err,
		), nil
	}
	return fmt.Sprintf("Deleted domain: %s\nDKIM keys and OpenDKIM mappings were removed.", domain), nil
}

func (a *App) AddUser(ctx context.Context, email, mailboxPath, plainPassword string) error {
	email = normalizeEmail(email)
	if err := validateEmail(email); err != nil {
		return err
	}
	if strings.TrimSpace(plainPassword) == "" {
		return errors.New("password is required")
	}
	_, domain := splitEmail(email)
	d, err := a.requireActiveDomain(ctx, domain)
	if err != nil {
		return err
	}
	exists, err := a.userExists(ctx, email)
	if err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("user already exists: %s", email)
	}
	if mailboxPath == "" {
		mailboxPath = defaultMailboxPath(email)
	} else {
		mailboxPath = filepath.ToSlash(strings.TrimSpace(mailboxPath))
	}
	hash, err := hashPasswordSHA512Crypt(plainPassword)
	if err != nil {
		return err
	}

	_, err = a.db.ExecContext(ctx, `
		INSERT INTO virtual_users (domain_id, email, password, mailbox, active)
		VALUES ($1, $2, $3, $4, true)
	`, d.ID, email, hash, mailboxPath)
	if err != nil {
		return err
	}
	return nil
}

func (a *App) RenameUser(ctx context.Context, oldEmail, newEmail, newMailbox string) error {
	oldEmail = normalizeEmail(oldEmail)
	newEmail = normalizeEmail(newEmail)
	if err := validateEmail(oldEmail); err != nil {
		return err
	}
	if err := validateEmail(newEmail); err != nil {
		return err
	}
	exists, err := a.userExists(ctx, oldEmail)
	if err != nil {
		return err
	}
	if !exists {
		return fmt.Errorf("user not found: %s", oldEmail)
	}
	if oldEmail != newEmail {
		exists, err = a.userExists(ctx, newEmail)
		if err != nil {
			return err
		}
		if exists {
			return fmt.Errorf("user already exists: %s", newEmail)
		}
	}
	_, newDomain := splitEmail(newEmail)
	d, err := a.requireActiveDomain(ctx, newDomain)
	if err != nil {
		return err
	}
	if newMailbox == "" {
		newMailbox = defaultMailboxPath(newEmail)
	} else {
		newMailbox = filepath.ToSlash(strings.TrimSpace(newMailbox))
	}
	res, err := a.db.ExecContext(ctx, `
		UPDATE virtual_users
		SET domain_id = $1,
			email = $2,
			mailbox = $3
		WHERE email = $4
	`, d.ID, newEmail, newMailbox, oldEmail)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("user not found: %s", oldEmail)
	}
	return nil
}

func (a *App) SetPassword(ctx context.Context, email, plainPassword string) error {
	email = normalizeEmail(email)
	if err := validateEmail(email); err != nil {
		return err
	}
	if strings.TrimSpace(plainPassword) == "" {
		return errors.New("password is required")
	}
	hash, err := hashPasswordSHA512Crypt(plainPassword)
	if err != nil {
		return err
	}
	res, err := a.db.ExecContext(ctx, `UPDATE virtual_users SET password = $1 WHERE email = $2`, hash, email)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("user not found: %s", email)
	}
	return nil
}

func (a *App) SetUserActive(ctx context.Context, email string, active bool) error {
	email = normalizeEmail(email)
	if err := validateEmail(email); err != nil {
		return err
	}
	res, err := a.db.ExecContext(ctx, `UPDATE virtual_users SET active = $1 WHERE email = $2`, active, email)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("user not found: %s", email)
	}
	return nil
}

func (a *App) DeleteUser(ctx context.Context, email string) error {
	email = normalizeEmail(email)
	if err := validateEmail(email); err != nil {
		return err
	}
	res, err := a.db.ExecContext(ctx, `DELETE FROM virtual_users WHERE email = $1`, email)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("user not found: %s", email)
	}
	return nil
}

func (a *App) ShowUser(ctx context.Context, email string) (User, error) {
	email = normalizeEmail(email)
	if err := validateEmail(email); err != nil {
		return User{}, err
	}
	var u User
	err := a.db.QueryRowContext(ctx, `
		SELECT u.id, u.domain_id, d.name, u.email, u.mailbox, u.active
		FROM virtual_users u
		JOIN virtual_domains d ON d.id = u.domain_id
		WHERE u.email = $1
	`, email).Scan(&u.ID, &u.DomainID, &u.Domain, &u.Email, &u.Mailbox, &u.Active)
	if err != nil {
		return User{}, err
	}
	u.Maildir = filepath.Join(a.cfg.VmailRoot, filepath.FromSlash(u.Mailbox), "Maildir")
	if st, err := os.Stat(u.Maildir); err == nil && st.IsDir() {
		u.Exists = true
	}
	return u, nil
}

func (a *App) ListUsers(ctx context.Context, domain string) ([]User, error) {
	q := `
		SELECT u.id, u.domain_id, d.name, u.email, u.mailbox, u.active
		FROM virtual_users u
		JOIN virtual_domains d ON d.id = u.domain_id
	`
	var rows *sql.Rows
	var err error
	if strings.TrimSpace(domain) == "" {
		rows, err = a.db.QueryContext(ctx, q+` ORDER BY d.name, u.email`)
	} else {
		domain = normalizeDomain(domain)
		if err = validateDomain(domain); err != nil {
			return nil, err
		}
		rows, err = a.db.QueryContext(ctx, q+` WHERE d.name = $1 ORDER BY u.email`, domain)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []User
	for rows.Next() {
		var u User
		if err := rows.Scan(&u.ID, &u.DomainID, &u.Domain, &u.Email, &u.Mailbox, &u.Active); err != nil {
			return nil, err
		}
		u.Maildir = filepath.Join(a.cfg.VmailRoot, filepath.FromSlash(u.Mailbox), "Maildir")
		if st, err := os.Stat(u.Maildir); err == nil && st.IsDir() {
			u.Exists = true
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

func (a *App) AddAlias(ctx context.Context, source, destination string) error {
	source = normalizeAliasSource(source)
	destination = normalizeEmail(destination)
	if err := validateAliasSource(source); err != nil {
		return err
	}
	if !strings.HasPrefix(source, "@") {
		if err := validateEmail(destination); err != nil {
			return err
		}
	}
	if err := validateEmail(destination); err != nil {
		return err
	}
	d, err := a.requireActiveDomain(ctx, aliasDomain(source))
	if err != nil {
		return err
	}
	_, err = a.db.ExecContext(ctx, `
		INSERT INTO virtual_aliases (domain_id, source, destination, active)
		VALUES ($1, $2, $3, true)
	`, d.ID, source, destination)
	return err
}

func (a *App) DeleteAlias(ctx context.Context, source string) error {
	source = normalizeAliasSource(source)
	if err := validateAliasSource(source); err != nil {
		return err
	}
	res, err := a.db.ExecContext(ctx, `DELETE FROM virtual_aliases WHERE source = $1`, source)
	if err != nil {
		return err
	}
	n, _ := res.RowsAffected()
	if n == 0 {
		return fmt.Errorf("alias not found: %s", source)
	}
	return nil
}

func (a *App) ListAliases(ctx context.Context) ([]Alias, error) {
	rows, err := a.db.QueryContext(ctx, `
		SELECT a.id, a.domain_id, d.name, a.source, a.destination, a.active
		FROM virtual_aliases a
		JOIN virtual_domains d ON d.id = a.domain_id
		ORDER BY d.name, a.source
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Alias
	for rows.Next() {
		var a Alias
		if err := rows.Scan(&a.ID, &a.DomainID, &a.Domain, &a.Source, &a.Destination, &a.Active); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (a *App) ListAliasesByDomain(ctx context.Context, domain string) ([]Alias, error) {
	domain = normalizeDomain(domain)
	if err := validateDomain(domain); err != nil {
		return nil, err
	}
	rows, err := a.db.QueryContext(ctx, `
		SELECT a.id, a.domain_id, d.name, a.source, a.destination, a.active
		FROM virtual_aliases a
		JOIN virtual_domains d ON d.id = a.domain_id
		WHERE d.name = $1
		ORDER BY a.source
	`, domain)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []Alias
	for rows.Next() {
		var a Alias
		if err := rows.Scan(&a.ID, &a.DomainID, &a.Domain, &a.Source, &a.Destination, &a.Active); err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

func (a *App) AddCatchAll(ctx context.Context, domain, destination string) error {
	domain = normalizeDomain(domain)
	destination = normalizeEmail(destination)
	if err := validateDomain(domain); err != nil {
		return err
	}
	if err := validateEmail(destination); err != nil {
		return err
	}
	return a.AddAlias(ctx, "@"+domain, destination)
}

func (a *App) MkdirMaildir(ctx context.Context, email string) (string, error) {
	email = normalizeEmail(email)
	u, err := a.ShowUser(ctx, email)
	if err != nil {
		return "", err
	}
	path := u.Maildir
	mailboxRoot := filepath.Dir(path)
	if err := os.MkdirAll(mailboxRoot, 0700); err != nil {
		return "", err
	}
	for _, p := range []string{
		filepath.Join(path, "cur"),
		filepath.Join(path, "new"),
		filepath.Join(path, "tmp"),
		filepath.Join(path, ".Drafts", "cur"),
		filepath.Join(path, ".Drafts", "new"),
		filepath.Join(path, ".Drafts", "tmp"),
		filepath.Join(path, ".Sent", "cur"),
		filepath.Join(path, ".Sent", "new"),
		filepath.Join(path, ".Sent", "tmp"),
		filepath.Join(path, ".Trash", "cur"),
		filepath.Join(path, ".Trash", "new"),
		filepath.Join(path, ".Trash", "tmp"),
		filepath.Join(path, ".Junk", "cur"),
		filepath.Join(path, ".Junk", "new"),
		filepath.Join(path, ".Junk", "tmp"),
	} {
		if err := os.MkdirAll(p, 0700); err != nil {
			return "", err
		}
	}
	if err := chownPathChain(a.cfg.VmailRoot, mailboxRoot, a.cfg.VmailUID, a.cfg.VmailGID, 0700); err != nil {
		return "", err
	}
	if err := walkMaildirTree(path, a.cfg.VmailUID, a.cfg.VmailGID); err != nil {
		return "", err
	}
	return path, nil
}

func chownPathChain(root, target string, uid, gid int, perm os.FileMode) error {
	root = filepath.Clean(root)
	target = filepath.Clean(target)

	rel, err := filepath.Rel(root, target)
	if err != nil {
		return err
	}
	if rel == "." {
		return nil
	}
	if rel == ".." || strings.HasPrefix(rel, ".."+string(os.PathSeparator)) {
		return fmt.Errorf("path %s escapes root %s", target, root)
	}

	current := root
	for _, part := range strings.Split(rel, string(os.PathSeparator)) {
		if part == "" || part == "." {
			continue
		}
		current = filepath.Join(current, part)
		if err := os.Chown(current, uid, gid); err != nil {
			return err
		}
		if err := os.Chmod(current, perm); err != nil {
			return err
		}
	}
	return nil
}

func walkMaildirTree(root string, uid, gid int) error {
	return filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if err := os.Chown(path, uid, gid); err != nil {
			return err
		}
		perm := os.FileMode(0600)
		if info.IsDir() {
			perm = 0700
		}
		return os.Chmod(path, perm)
	})
}

var (
	emailRe = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$`)
)

func normalizeDomain(domain string) string {
	return strings.ToLower(strings.TrimSpace(domain))
}

func normalizeEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

func normalizeAliasSource(source string) string {
	return strings.ToLower(strings.TrimSpace(source))
}

func validateEmail(email string) error {
	email = normalizeEmail(email)
	if !emailRe.MatchString(email) {
		return fmt.Errorf("invalid email: %s", email)
	}
	return nil
}

func validateDomain(domain string) error {
	domain = normalizeDomain(domain)
	if domain == "" {
		return errors.New("domain is required")
	}
	if len(domain) > 253 {
		return fmt.Errorf("invalid domain: %s", domain)
	}
	if strings.HasPrefix(domain, ".") || strings.HasSuffix(domain, ".") {
		return fmt.Errorf("invalid domain: %s", domain)
	}

	labels := strings.Split(domain, ".")
	if len(labels) < 2 {
		return fmt.Errorf("invalid domain: %s", domain)
	}

	for i, label := range labels {
		if label == "" || len(label) > 63 {
			return fmt.Errorf("invalid domain: %s", domain)
		}
		if strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return fmt.Errorf("invalid domain: %s", domain)
		}

		hasLetter := false
		for _, r := range label {
			isLower := r >= 'a' && r <= 'z'
			isDigit := r >= '0' && r <= '9'
			if isLower {
				hasLetter = true
			}
			if !isLower && !isDigit && r != '-' {
				return fmt.Errorf("invalid domain: %s", domain)
			}
		}

		if i == len(labels)-1 && (!hasLetter || len(label) < 2) {
			return fmt.Errorf("invalid domain: %s", domain)
		}
	}

	return nil
}

func addedDomain(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return normalizeDomain(values[0])
}

func addedUser(values []string) string {
	if len(values) == 0 {
		return ""
	}
	return normalizeEmail(values[0])
}

func addedDomainFromScopedUser(values []string) string {
	if len(values) < 2 {
		return ""
	}
	email, err := scopedEmail(values[1], values[0])
	if err != nil {
		return ""
	}
	_, domain := splitEmail(email)
	return domain
}

func addedUserFromScopedUser(values []string) string {
	if len(values) < 2 {
		return ""
	}
	email, err := scopedEmail(values[1], values[0])
	if err != nil {
		return ""
	}
	return email
}

func (m *model) rememberAddedDomain(domain string) {
	domain = normalizeDomain(domain)
	if domain == "" {
		return
	}
	m.selectedDomain = domain
	m.selectedDomainActive = true
	m.domainAddFocused = false
}

func (m *model) rememberAddedUser(email string) {
	email = normalizeEmail(email)
	if email == "" {
		return
	}
	m.selectedUser = email
	m.selectedUserActive = true
	m.userAddFocused = false
}

func (m *model) rememberSuccessfulActionSelection() {
	switch m.formAction {
	case actionAddDomain:
		m.rememberAddedDomain(addedDomain(m.lastValues))
	case actionAddUser:
		m.rememberAddedUser(addedUser(m.lastValues))
		_, domain := splitEmail(addedUser(m.lastValues))
		m.rememberAddedDomain(domain)
	case actionAddDomainUser:
		m.rememberAddedUser(addedUserFromScopedUser(m.lastValues))
		m.rememberAddedDomain(addedDomainFromScopedUser(m.lastValues))
	}
}

func validateAliasSource(source string) error {
	source = normalizeAliasSource(source)
	if strings.HasPrefix(source, "@") {
		return validateDomain(strings.TrimPrefix(source, "@"))
	}
	return validateEmail(source)
}

func splitEmail(email string) (local, domain string) {
	parts := strings.SplitN(email, "@", 2)
	if len(parts) != 2 {
		return email, ""
	}
	return parts[0], parts[1]
}

func defaultMailboxPath(email string) string {
	local, domain := splitEmail(email)
	return filepath.ToSlash(filepath.Join(domain, local))
}

func aliasDomain(source string) string {
	if strings.HasPrefix(source, "@") {
		return strings.TrimPrefix(source, "@")
	}
	_, d := splitEmail(source)
	return d
}

func scopedEmail(input, domain string) (string, error) {
	input = normalizeEmail(input)
	domain = normalizeDomain(domain)
	if input == "" {
		return "", errors.New("email is required")
	}
	if strings.Contains(input, "@") {
		if err := validateEmail(input); err != nil {
			return "", err
		}
		_, gotDomain := splitEmail(input)
		if !strings.EqualFold(gotDomain, domain) {
			return "", fmt.Errorf("email must belong to domain %s", domain)
		}
		return input, nil
	}
	email := input + "@" + domain
	if err := validateEmail(email); err != nil {
		return "", err
	}
	return email, nil
}

func scopedAliasSource(input, domain string) (string, error) {
	input = normalizeAliasSource(input)
	domain = normalizeDomain(domain)
	if input == "" {
		return "", errors.New("source is required")
	}
	if input == "@" || input == "@"+domain {
		return "@" + domain, nil
	}
	if strings.Contains(input, "@") {
		if err := validateAliasSource(input); err != nil {
			return "", err
		}
		if !strings.EqualFold(aliasDomain(input), domain) {
			return "", fmt.Errorf("alias must belong to domain %s", domain)
		}
		return input, nil
	}
	source := input + "@" + domain
	if err := validateAliasSource(source); err != nil {
		return "", err
	}
	return source, nil
}

func resolvedMailbox(email, mailboxPath string) string {
	mailbox := filepath.ToSlash(strings.TrimSpace(mailboxPath))
	if mailbox != "" {
		return mailbox
	}
	return defaultMailboxPath(email)
}

func confirmDomain(expected, actual string) error {
	expected = normalizeDomain(expected)
	actual = normalizeDomain(actual)
	if actual != expected {
		return fmt.Errorf("confirmation must match domain: %s", expected)
	}
	return nil
}

func confirmEmail(expected, actual string) error {
	expected = normalizeEmail(expected)
	actual = normalizeEmail(actual)
	if actual != expected {
		return fmt.Errorf("confirmation must match email: %s", expected)
	}
	return nil
}

func addUserAndCreateMaildir(ctx context.Context, app *App, email, mailboxPath, plainPassword string) (string, error) {
	email = normalizeEmail(email)
	mailbox := resolvedMailbox(email, mailboxPath)
	maildir := filepath.Join(app.cfg.VmailRoot, filepath.FromSlash(mailbox), "Maildir")

	if err := app.AddUser(ctx, email, mailboxPath, plainPassword); err != nil {
		return "", err
	}

	createdPath, err := app.MkdirMaildir(ctx, email)
	if err != nil {
		return fmt.Sprintf(
			"Added user: %s\nMailbox path: %s\nMaildir: %s\nWarning: user was created in DB, but automatic Maildir creation failed: %v",
			email,
			mailbox,
			maildir,
			err,
		), nil
	}

	return fmt.Sprintf(
		"Added user: %s\nMailbox path: %s\nMaildir created automatically: %s",
		email,
		mailbox,
		createdPath,
	), nil
}

func hashPasswordSHA512Crypt(plain string) (string, error) {
	saltBytes := make([]byte, 12)
	if _, err := rand.Read(saltBytes); err != nil {
		return "", err
	}
	const alphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789./"
	buf := make([]byte, len(saltBytes))
	for i, b := range saltBytes {
		buf[i] = alphabet[int(b)%len(alphabet)]
	}
	salt := "$6$" + string(buf)
	crypter := sha512_crypt.New()
	return crypter.Generate([]byte(plain), []byte(salt))
}

// ---------- TUI ----------

type screen int

const (
	screenMenu screen = iota
	screenForm
	screenTable
	screenLog
)

type menuID string

const (
	menuRoot     menuID = "root"
	menuDomains  menuID = "domains"
	menuDomain   menuID = "domain"
	menuUsers    menuID = "users"
	menuUser     menuID = "user"
	menuAliases  menuID = "aliases"
	menuSettings menuID = "settings"
)

type actionID string

const (
	actionViewSettings            actionID = "view_settings"
	actionAddDomain               actionID = "add_domain"
	actionListDomains             actionID = "list_domains"
	actionShowSelectedDomainDNS   actionID = "show_selected_domain_dns"
	actionAddUser                 actionID = "add_user"
	actionSetPassword             actionID = "set_password"
	actionDisableUser             actionID = "disable_user"
	actionEnableUser              actionID = "enable_user"
	actionListUsers               actionID = "list_users"
	actionAddAlias                actionID = "add_alias"
	actionListAliases             actionID = "list_aliases"
	actionDeleteAlias             actionID = "delete_alias"
	actionDeleteUser              actionID = "delete_user"
	actionAddCatchall             actionID = "add_catchall"
	actionDeleteDomain            actionID = "delete_domain"
	actionRenameUser              actionID = "rename_user"
	actionShowUser                actionID = "show_user"
	actionDeleteSelectedDomain    actionID = "delete_selected_domain"
	actionListDomainUsers         actionID = "list_domain_users"
	actionAddDomainUser           actionID = "add_domain_user"
	actionShowSelectedUser        actionID = "show_selected_user"
	actionSetSelectedUserPassword actionID = "set_selected_user_password"
	actionDisableSelectedUser     actionID = "disable_selected_user"
	actionEnableSelectedUser      actionID = "enable_selected_user"
	actionDeleteSelectedUser      actionID = "delete_selected_user"
	actionRenameSelectedUser      actionID = "rename_selected_user"
	actionListDomainAliases       actionID = "list_domain_aliases"
	actionAddDomainAlias          actionID = "add_domain_alias"
	actionDeleteDomainAlias       actionID = "delete_domain_alias"
	actionAddDomainCatchall       actionID = "add_domain_catchall"
)

type menuItem struct {
	title        string
	description  string
	action       actionID
	nextMenu     menuID
	actionValues []string
	domainName   string
	domainActive bool
	userEmail    string
}

func (m menuItem) FilterValue() string { return m.title + " " + m.description }
func (m menuItem) Title() string       { return m.title }
func (m menuItem) Description() string { return m.description }

type keyMap struct {
	Enter    key.Binding
	Back     key.Binding
	Quit     key.Binding
	Refresh  key.Binding
	Tab      key.Binding
	Prev     key.Binding
	Run      key.Binding
	Password key.Binding
}

func defaultKeyMap() keyMap {
	return keyMap{
		Enter:    key.NewBinding(key.WithKeys("enter"), key.WithHelp("enter", "select/submit")),
		Back:     key.NewBinding(key.WithKeys("esc", "b"), key.WithHelp("esc/b", "back")),
		Quit:     key.NewBinding(key.WithKeys("q", "ctrl+c"), key.WithHelp("q", "quit")),
		Refresh:  key.NewBinding(key.WithKeys("r"), key.WithHelp("r", "refresh")),
		Tab:      key.NewBinding(key.WithKeys("tab"), key.WithHelp("tab", "next field")),
		Prev:     key.NewBinding(key.WithKeys("shift+tab"), key.WithHelp("shift+tab", "prev field")),
		Run:      key.NewBinding(key.WithKeys("ctrl+s"), key.WithHelp("ctrl+s", "run")),
		Password: key.NewBinding(key.WithKeys("ctrl+p"), key.WithHelp("ctrl+p", "toggle password")),
	}
}

type formField struct {
	label       string
	placeholder string
	required    bool
	secret      bool
}

type commandSpec struct {
	Title         string
	Description   string
	Fields        []formField
	Action        func(context.Context, *App, []string) (viewMode, string, [][]string, error)
	RefreshAction actionID
}

type viewMode int

const (
	viewLog viewMode = iota
	viewTable
)

type actionResultMsg struct {
	title string
	mode  viewMode
	log   string
	rows  [][]string
	err   error
}

type model struct {
	app                  *App
	width                int
	height               int
	screen               screen
	currentMenu          menuID
	menuStack            []menuID
	menu                 list.Model
	table                table.Model
	domainTable          table.Model
	userTable            table.Model
	help                 help.Model
	spinner              spinner.Model
	keys                 keyMap
	busy                 bool
	status               string
	logOutput            string
	logTitle             string
	formTitle            string
	formDesc             string
	formAction           actionID
	actionValues         []string
	inputs               []textinput.Model
	fields               []formField
	focusIndex           int
	showSecret           map[int]bool
	lastAction           actionID
	lastValues           []string
	selectedDomain       string
	selectedDomainActive bool
	selectedUser         string
	selectedUserActive   bool
	domainList           []Domain
	domainTableMessage   string
	domainAddFocused     bool
	userList             []User
	userTableMessage     string
	userAddFocused       bool
}

var (
	appPadding    = lipgloss.NewStyle().Padding(1, 2)
	titleStyle    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("212"))
	subtitleStyle = lipgloss.NewStyle().Foreground(lipgloss.Color("245"))
	okStyle       = lipgloss.NewStyle().Foreground(lipgloss.Color("42")).Bold(true)
	boxStyle      = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color("62")).Padding(1, 2)
	mutedStyle    = lipgloss.NewStyle().Foreground(lipgloss.Color("244"))
	inputLabel    = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("111"))
)

const tableCellHorizontalFrame = 2

func themedTableStyles(selected bool) table.Styles {
	styles := table.DefaultStyles()
	styles.Header = styles.Header.Foreground(lipgloss.Color("212")).Bold(true)
	if selected {
		styles.Selected = styles.Selected.Foreground(lipgloss.Color("230")).Background(lipgloss.Color("62")).Bold(true)
	} else {
		styles.Selected = lipgloss.NewStyle()
	}
	return styles
}

func newTableModel() table.Model {
	tbl := table.New(
		table.WithColumns([]table.Column{{Title: "Output", Width: 80}}),
		table.WithRows(nil),
		table.WithFocused(true),
	)
	tbl.SetStyles(themedTableStyles(true))
	return tbl
}

func setTableActiveSelection(tbl *table.Model, active bool) {
	tbl.SetStyles(themedTableStyles(active))
}

func menuPanelWidth(totalWidth int) int {
	return max(30, totalWidth-10)
}

func panelContentWidth(totalWidth int) int {
	return max(20, menuPanelWidth(totalWidth)-boxStyle.GetHorizontalFrameSize())
}

func tableColumnBudget(totalWidth, columns int) int {
	return max(columns, panelContentWidth(totalWidth)-columns*tableCellHorizontalFrame)
}

func resultBoxWidth(totalWidth int) int {
	return max(30, totalWidth-4)
}

func resultContentWidth(totalWidth int) int {
	return max(20, resultBoxWidth(totalWidth)-boxStyle.GetHorizontalFrameSize())
}

func resultTableColumnBudget(totalWidth, columns int) int {
	return max(columns, resultContentWidth(totalWidth)-columns*tableCellHorizontalFrame)
}

func equalWeights(count int) []int {
	weights := make([]int, count)
	for i := range weights {
		weights[i] = 1
	}
	return weights
}

func distributeColumnWidths(total int, mins []int, weights []int) []int {
	widths := make([]int, len(mins))
	if len(mins) == 0 || total <= 0 {
		return widths
	}

	if total <= len(mins) {
		for i := 0; i < total; i++ {
			widths[i] = 1
		}
		return widths
	}

	minTotal := 0
	weightTotal := 0
	for i := range mins {
		minTotal += mins[i]
		weightTotal += weights[i]
	}

	if total < minTotal {
		remaining := total
		for i := range widths {
			if i == len(widths)-1 {
				widths[i] = remaining
				break
			}
			width := total * weights[i] / weightTotal
			if width < 1 {
				width = 1
			}
			maxWidth := remaining - (len(widths) - i - 1)
			if width > maxWidth {
				width = maxWidth
			}
			widths[i] = width
			remaining -= width
		}
		return widths
	}

	copy(widths, mins)
	remaining := total - minTotal
	for i := range widths {
		if remaining == 0 {
			break
		}
		extra := remaining
		if i < len(widths)-1 {
			extra = (total - minTotal) * weights[i] / weightTotal
			maxExtra := remaining
			if extra > maxExtra {
				extra = maxExtra
			}
		}
		widths[i] += extra
		remaining -= extra
	}

	return widths
}

func initialModel(app *App) model {
	sp := spinner.New()
	sp.Spinner = spinner.Dot

	tbl := newTableModel()
	domainTable := newTableModel()
	domainTable.Blur()
	userTable := newTableModel()
	userTable.Blur()

	m := model{
		app:              app,
		screen:           screenMenu,
		table:            tbl,
		domainTable:      domainTable,
		userTable:        userTable,
		help:             help.New(),
		spinner:          sp,
		keys:             defaultKeyMap(),
		status:           "Ready",
		showSecret:       map[int]bool{},
		domainAddFocused: true,
		userAddFocused:   true,
	}
	m.setMenu(menuRoot)
	return m
}

func (m model) menuLabel(id menuID) string {
	switch id {
	case menuDomains:
		return "Domains"
	case menuDomain:
		if strings.TrimSpace(m.selectedDomain) != "" {
			return m.selectedDomain
		}
		return "Domain"
	case menuUsers:
		return "Users"
	case menuUser:
		if strings.TrimSpace(m.selectedUser) != "" {
			return m.selectedUser
		}
		return "User"
	case menuAliases:
		return "Aliases"
	case menuSettings:
		return "Settings"
	default:
		return "Mail Admin"
	}
}

func (m model) buildMenuTitle(current menuID) string {
	parts := []string{m.menuLabel(menuRoot)}
	for _, id := range m.menuStack {
		if id == menuRoot {
			continue
		}
		parts = append(parts, m.menuLabel(id))
	}
	if current != menuRoot {
		parts = append(parts, m.menuLabel(current))
	}
	return strings.Join(parts, " / ")
}

func (m model) loadDomains() ([]Domain, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return m.app.ListDomains(ctx)
}

func (m model) loadUsers(domain string) ([]User, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return m.app.ListUsers(ctx, domain)
}

func (m model) domainTableColumns() []table.Column {
	widths := distributeColumnWidths(tableColumnBudget(m.width, 2), []int{26, 10}, []int{75, 25})
	return []table.Column{
		{Title: "Domain", Width: widths[0]},
		{Title: "Active", Width: widths[1]},
	}
}

func (m *model) setDomainTableFocus(addFocused bool) {
	if addFocused || len(m.domainList) == 0 {
		m.domainAddFocused = true
		m.domainTable.Blur()
		setTableActiveSelection(&m.domainTable, false)
		return
	}
	m.domainAddFocused = false
	m.domainTable.Focus()
	setTableActiveSelection(&m.domainTable, true)
}

func (m *model) setDomainTableRows(domains []Domain, message string) {
	m.domainList = domains
	m.domainTableMessage = message

	cursor := m.domainTable.Cursor()
	rows := make([]table.Row, 0, max(1, len(domains)))
	if len(domains) == 0 {
		label := strings.TrimSpace(message)
		if label == "" {
			label = "No domains yet"
		}
		rows = append(rows, table.Row{label, ""})
	} else {
		for _, d := range domains {
			active := "yes"
			if !d.Active {
				active = "no"
			}
			rows = append(rows, table.Row{d.Name, active})
		}
	}

	m.domainTable.SetWidth(panelContentWidth(m.width))
	m.domainTable.SetHeight(max(6, m.height-20))
	m.domainTable.SetRows(nil)
	m.domainTable.SetColumns(m.domainTableColumns())
	m.domainTable.SetRows(rows)
	if len(rows) == 0 {
		m.domainTable.SetCursor(0)
		return
	}
	if cursor >= len(rows) {
		cursor = len(rows) - 1
	}
	if cursor < 0 {
		cursor = 0
	}
	m.domainTable.SetCursor(cursor)
}

func (m *model) refreshDomainList() {
	domains, err := m.loadDomains()
	if err != nil {
		m.setDomainTableRows(nil, "Failed to load domains: "+err.Error())
		m.setDomainTableFocus(true)
		m.status = "Failed to load domains"
		return
	}

	m.setDomainTableRows(domains, "")
	if len(domains) == 0 {
		m.setDomainTableFocus(true)
		return
	}

	selected := normalizeDomain(m.selectedDomain)
	if selected != "" {
		for i, d := range domains {
			if d.Name == selected {
				m.selectedDomainActive = d.Active
				m.domainTable.SetCursor(i)
				m.setDomainTableFocus(false)
				return
			}
		}
		m.selectedDomainActive = false
	}

	m.domainTable.SetCursor(0)
	m.setDomainTableFocus(m.domainAddFocused)
}

func (m model) updateDomainsMenu(msg tea.KeyMsg) (model, tea.Cmd) {
	if key.Matches(msg, m.keys.Refresh) {
		m.refreshDomainList()
		m.status = "Refreshed domains"
		return m, nil
	}

	switch msg.String() {
	case "up":
		if m.domainAddFocused {
			return m, nil
		}
		if m.domainTable.Cursor() == 0 {
			m.setDomainTableFocus(true)
			m.status = "Focused Add domain"
			return m, nil
		}
	case "down":
		if m.domainAddFocused {
			if len(m.domainList) == 0 {
				return m, nil
			}
			m.setDomainTableFocus(false)
			m.status = "Focused domains"
			return m, nil
		}
	}

	if key.Matches(msg, m.keys.Tab) || key.Matches(msg, m.keys.Prev) {
		if m.domainAddFocused {
			if len(m.domainList) == 0 {
				return m, nil
			}
			m.setDomainTableFocus(false)
			m.status = "Focused domains"
			return m, nil
		}
		m.setDomainTableFocus(true)
		m.status = "Focused Add domain"
		return m, nil
	}

	if key.Matches(msg, m.keys.Enter) {
		if m.domainAddFocused {
			return m.startAction(actionAddDomain, nil)
		}
		if len(m.domainList) == 0 {
			return m, nil
		}
		idx := m.domainTable.Cursor()
		if idx < 0 || idx >= len(m.domainList) {
			return m, nil
		}
		m.selectedDomain = m.domainList[idx].Name
		m.selectedDomainActive = m.domainList[idx].Active
		m.selectedUser = ""
		m.selectedUserActive = false
		return m.openMenu(menuDomain)
	}

	if !m.domainAddFocused {
		var cmd tea.Cmd
		m.domainTable, cmd = m.domainTable.Update(msg)
		return m, cmd
	}

	return m, nil
}

func (m model) userTableColumns() []table.Column {
	widths := distributeColumnWidths(tableColumnBudget(m.width, 4), []int{20, 16, 8, 12}, []int{38, 30, 12, 20})
	return []table.Column{
		{Title: "Email", Width: widths[0]},
		{Title: "Mailbox", Width: widths[1]},
		{Title: "Active", Width: widths[2]},
		{Title: "Maildir", Width: widths[3]},
	}
}

func (m *model) setUserTableFocus(addFocused bool) {
	if addFocused || len(m.userList) == 0 {
		m.userAddFocused = true
		m.userTable.Blur()
		setTableActiveSelection(&m.userTable, false)
		return
	}
	m.userAddFocused = false
	m.userTable.Focus()
	setTableActiveSelection(&m.userTable, true)
}

func (m *model) setUserTableRows(users []User, message string) {
	m.userList = users
	m.userTableMessage = message

	cursor := m.userTable.Cursor()
	rows := make([]table.Row, 0, max(1, len(users)))
	if len(users) == 0 {
		label := strings.TrimSpace(message)
		if label == "" {
			label = "No users yet"
		}
		rows = append(rows, table.Row{label, "", "", ""})
	} else {
		for _, u := range users {
			active := "yes"
			if !u.Active {
				active = "no"
			}
			maildir := "missing"
			if u.Exists {
				maildir = "ready"
			}
			rows = append(rows, table.Row{u.Email, u.Mailbox, active, maildir})
		}
	}

	m.userTable.SetWidth(panelContentWidth(m.width))
	m.userTable.SetHeight(max(6, m.height-20))
	m.userTable.SetRows(nil)
	m.userTable.SetColumns(m.userTableColumns())
	m.userTable.SetRows(rows)
	if len(rows) == 0 {
		m.userTable.SetCursor(0)
		return
	}
	if cursor >= len(rows) {
		cursor = len(rows) - 1
	}
	if cursor < 0 {
		cursor = 0
	}
	m.userTable.SetCursor(cursor)
}

func (m *model) refreshUserList() {
	users, err := m.loadUsers(m.selectedDomain)
	if err != nil {
		m.setUserTableRows(nil, "Failed to load users: "+err.Error())
		m.setUserTableFocus(true)
		m.status = "Failed to load users"
		return
	}

	m.setUserTableRows(users, "")
	if len(users) == 0 {
		m.setUserTableFocus(true)
		return
	}

	selected := normalizeEmail(m.selectedUser)
	if selected != "" {
		for i, u := range users {
			if u.Email == selected {
				m.selectedUserActive = u.Active
				m.userTable.SetCursor(i)
				m.setUserTableFocus(false)
				return
			}
		}
		m.selectedUserActive = false
	}

	m.userTable.SetCursor(0)
	m.setUserTableFocus(m.userAddFocused)
}

func (m model) updateUsersMenu(msg tea.KeyMsg) (model, tea.Cmd) {
	if key.Matches(msg, m.keys.Refresh) {
		m.refreshUserList()
		m.status = fmt.Sprintf("Refreshed users in %s", m.selectedDomain)
		return m, nil
	}

	switch msg.String() {
	case "up":
		if m.userAddFocused {
			return m, nil
		}
		if m.userTable.Cursor() == 0 {
			m.setUserTableFocus(true)
			m.status = "Focused Add user"
			return m, nil
		}
	case "down":
		if m.userAddFocused {
			if len(m.userList) == 0 {
				return m, nil
			}
			m.setUserTableFocus(false)
			m.status = "Focused users"
			return m, nil
		}
	}

	if key.Matches(msg, m.keys.Tab) || key.Matches(msg, m.keys.Prev) {
		if m.userAddFocused {
			if len(m.userList) == 0 {
				return m, nil
			}
			m.setUserTableFocus(false)
			m.status = "Focused users"
			return m, nil
		}
		m.setUserTableFocus(true)
		m.status = "Focused Add user"
		return m, nil
	}

	if key.Matches(msg, m.keys.Enter) {
		if m.userAddFocused {
			return m.startAction(actionAddDomainUser, []string{m.selectedDomain})
		}
		if len(m.userList) == 0 {
			return m, nil
		}
		idx := m.userTable.Cursor()
		if idx < 0 || idx >= len(m.userList) {
			return m, nil
		}
		m.selectedUser = m.userList[idx].Email
		m.selectedUserActive = m.userList[idx].Active
		return m.openMenu(menuUser)
	}

	if !m.userAddFocused {
		var cmd tea.Cmd
		m.userTable, cmd = m.userTable.Update(msg)
		return m, cmd
	}

	return m, nil
}

func (m model) viewUsersMenu() string {
	panelWidth := menuPanelWidth(m.width)
	addStyle := boxStyle.Copy().Width(panelWidth)
	tableStyle := boxStyle.Copy().Width(panelWidth)
	addTitle := titleStyle.Render("Add user")
	addDesc := subtitleStyle.Render("Create a mailbox user in this domain")
	if m.userAddFocused {
		addStyle = addStyle.BorderForeground(lipgloss.Color("212"))
		tableStyle = tableStyle.BorderForeground(lipgloss.Color("240"))
		addTitle = okStyle.Render("Add user")
	} else {
		addStyle = addStyle.BorderForeground(lipgloss.Color("240"))
		tableStyle = tableStyle.BorderForeground(lipgloss.Color("212"))
	}

	usersTitle := titleStyle.Render(m.buildMenuTitle(menuUsers))
	usersDesc := subtitleStyle.Render("Use Up/Down to move between Add user and the user list")
	if len(m.userList) == 0 && m.userTableMessage == "" {
		usersDesc = subtitleStyle.Render("No users yet. Press Enter on Add user to create the first mailbox")
	}

	tableHeading := titleStyle.Render(fmt.Sprintf("Users (%d)", len(m.userList)))
	return lipgloss.JoinVertical(
		lipgloss.Left,
		usersTitle,
		usersDesc,
		"",
		addStyle.Render(addTitle+"\n"+addDesc),
		"",
		tableStyle.Render(tableHeading+"\n\n"+m.userTable.View()),
	)
}

func (m model) viewDomainsMenu() string {
	panelWidth := menuPanelWidth(m.width)
	addStyle := boxStyle.Copy().Width(panelWidth)
	tableStyle := boxStyle.Copy().Width(panelWidth)
	addTitle := titleStyle.Render("Add domain")
	addDesc := subtitleStyle.Render("Create a new virtual domain")
	if m.domainAddFocused {
		addStyle = addStyle.BorderForeground(lipgloss.Color("212"))
		tableStyle = tableStyle.BorderForeground(lipgloss.Color("240"))
		addTitle = okStyle.Render("Add domain")
	} else {
		addStyle = addStyle.BorderForeground(lipgloss.Color("240"))
		tableStyle = tableStyle.BorderForeground(lipgloss.Color("212"))
	}

	domainsTitle := titleStyle.Render(m.buildMenuTitle(menuDomains))
	domainsDesc := subtitleStyle.Render("Use Up/Down to move between Add domain and the domain list")
	if len(m.domainList) == 0 && m.domainTableMessage == "" {
		domainsDesc = subtitleStyle.Render("No domains yet. Press Enter on Add domain to create the first domain")
	}

	tableHeading := titleStyle.Render(fmt.Sprintf("Domains (%d)", len(m.domainList)))
	return lipgloss.JoinVertical(
		lipgloss.Left,
		domainsTitle,
		domainsDesc,
		"",
		addStyle.Render(addTitle+"\n"+addDesc),
		"",
		tableStyle.Render(tableHeading+"\n\n"+m.domainTable.View()),
	)
}

func (m model) itemsForMenu(id menuID) []list.Item {
	switch id {
	case menuDomains:
		return nil
	case menuDomain:
		state := "Active"
		if !m.selectedDomainActive {
			state = "Inactive"
		}
		return []list.Item{
			menuItem{title: "DNS records", description: fmt.Sprintf("Show MX, SPF, DKIM and DMARC for %s", m.selectedDomain), action: actionShowSelectedDomainDNS, actionValues: []string{m.selectedDomain}},
			menuItem{title: "Users", description: fmt.Sprintf("Manage users in %s", m.selectedDomain), nextMenu: menuUsers},
			menuItem{title: "Aliases", description: fmt.Sprintf("Manage aliases in %s", m.selectedDomain), nextMenu: menuAliases},
			menuItem{title: "Delete domain", description: fmt.Sprintf("Remove this domain (%s)", state), action: actionDeleteSelectedDomain, actionValues: []string{m.selectedDomain}},
		}
	case menuUsers:
		return nil
	case menuUser:
		items := []list.Item{
			menuItem{title: "Show user", description: "Show mailbox details", action: actionShowSelectedUser, actionValues: []string{m.selectedUser}},
			menuItem{title: "Set password", description: "Update mailbox password", action: actionSetSelectedUserPassword, actionValues: []string{m.selectedUser}},
			menuItem{title: "Rename user", description: "Rename this mailbox user", action: actionRenameSelectedUser, actionValues: []string{m.selectedDomain, m.selectedUser}},
		}
		if m.selectedUserActive {
			items = append(items, menuItem{title: "Disable user", description: "Deactivate this mailbox user", action: actionDisableSelectedUser, actionValues: []string{m.selectedUser}})
		} else {
			items = append(items, menuItem{title: "Enable user", description: "Activate this mailbox user", action: actionEnableSelectedUser, actionValues: []string{m.selectedUser}})
		}
		items = append(items, menuItem{title: "Delete user", description: "Delete this mailbox user", action: actionDeleteSelectedUser, actionValues: []string{m.selectedUser}})
		return items
	case menuAliases:
		return []list.Item{
			menuItem{title: "List aliases", description: "Show aliases only for this domain", action: actionListDomainAliases, actionValues: []string{m.selectedDomain}},
			menuItem{title: "Add alias", description: "Create an alias in this domain", action: actionAddDomainAlias, actionValues: []string{m.selectedDomain}},
			menuItem{title: "Delete alias", description: "Delete an alias from this domain", action: actionDeleteDomainAlias, actionValues: []string{m.selectedDomain}},
			menuItem{title: "Add catch-all", description: "Create a catch-all alias for this domain", action: actionAddDomainCatchall, actionValues: []string{m.selectedDomain}},
		}
	case menuSettings:
		return []list.Item{
			menuItem{title: "View configuration", description: "Show current database and mail storage settings", action: actionViewSettings},
		}
	default:
		return []list.Item{
			menuItem{title: "Domains", description: "Manage domains, users and aliases", nextMenu: menuDomains},
			menuItem{title: "Settings", description: "View current application settings", nextMenu: menuSettings},
		}
	}
}

func (m model) buildMenuModel(id menuID) list.Model {
	delegate := list.NewDefaultDelegate()
	delegate.ShowDescription = true
	menu := list.New(m.itemsForMenu(id), delegate, max(20, m.width-6), max(10, m.height-8))
	menu.Title = m.buildMenuTitle(id)
	menu.SetShowHelp(false)
	menu.SetFilteringEnabled(true)
	return menu
}

func (m *model) setMenu(id menuID) {
	m.currentMenu = id
	m.menu = m.buildMenuModel(id)
	if id == menuDomains {
		m.domainAddFocused = strings.TrimSpace(m.selectedDomain) == ""
		m.refreshDomainList()
	}
	if id == menuUsers {
		m.userAddFocused = strings.TrimSpace(m.selectedUser) == ""
		m.refreshUserList()
	}
}

func (m model) openMenu(id menuID) (model, tea.Cmd) {
	m.menuStack = append(m.menuStack, m.currentMenu)
	m.setMenu(id)
	m.status = fmt.Sprintf("Opened %s", m.menuLabel(id))
	return m, nil
}

func (m model) backMenu() (model, tea.Cmd) {
	if len(m.menuStack) == 0 {
		return m, nil
	}
	prev := m.menuStack[len(m.menuStack)-1]
	m.menuStack = m.menuStack[:len(m.menuStack)-1]
	if prev == menuDomains {
		m.selectedDomain = ""
		m.selectedDomainActive = false
		m.selectedUser = ""
		m.selectedUserActive = false
	}
	if prev == menuDomain {
		m.selectedUser = ""
		m.selectedUserActive = false
	}
	m.setMenu(prev)
	m.status = fmt.Sprintf("Back to %s", m.menuLabel(prev))
	return m, nil
}

func cloneStrings(values []string) []string {
	if len(values) == 0 {
		return nil
	}
	out := make([]string, len(values))
	copy(out, values)
	return out
}

func hardWrapText(text string, width int) string {
	if width <= 0 || text == "" {
		return text
	}
	lines := strings.Split(text, "\n")
	out := make([]string, 0, len(lines))
	for _, line := range lines {
		runes := []rune(line)
		if len(runes) == 0 {
			out = append(out, "")
			continue
		}
		for len(runes) > width {
			out = append(out, string(runes[:width]))
			runes = runes[width:]
		}
		out = append(out, string(runes))
	}
	return strings.Join(out, "\n")
}

func (m model) Init() tea.Cmd { return nil }

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.menu.SetSize(max(20, msg.Width-6), max(10, msg.Height-8))
		m.table.SetWidth(resultContentWidth(msg.Width))
		m.table.SetHeight(max(8, msg.Height-10))
		m.domainTable.SetWidth(panelContentWidth(msg.Width))
		m.domainTable.SetHeight(max(6, msg.Height-20))
		m.userTable.SetWidth(panelContentWidth(msg.Width))
		m.userTable.SetHeight(max(6, msg.Height-20))
		if m.currentMenu == menuDomains {
			m.setDomainTableRows(m.domainList, m.domainTableMessage)
			m.setDomainTableFocus(m.domainAddFocused)
		}
		if m.currentMenu == menuUsers {
			m.setUserTableRows(m.userList, m.userTableMessage)
			m.setUserTableFocus(m.userAddFocused)
		}
		return m, nil
	case tea.KeyMsg:
		if key.Matches(msg, m.keys.Quit) {
			return m, tea.Quit
		}
		if m.busy {
			return m, nil
		}
		switch m.screen {
		case screenMenu:
			if key.Matches(msg, m.keys.Back) && m.currentMenu != menuRoot {
				return m.backMenu()
			}
			if m.currentMenu == menuDomains {
				return m.updateDomainsMenu(msg)
			}
			if m.currentMenu == menuUsers {
				return m.updateUsersMenu(msg)
			}
			if key.Matches(msg, m.keys.Enter) {
				if item, ok := m.menu.SelectedItem().(menuItem); ok {
					if strings.TrimSpace(item.domainName) != "" {
						m.selectedDomain = item.domainName
						m.selectedDomainActive = item.domainActive
						m.selectedUser = ""
					}
					if strings.TrimSpace(item.userEmail) != "" {
						m.selectedUser = item.userEmail
					}
					if item.nextMenu != "" {
						return m.openMenu(item.nextMenu)
					}
					if item.action != "" {
						return m.startAction(item.action, item.actionValues)
					}
					return m, nil
				}
			}
			var cmd tea.Cmd
			m.menu, cmd = m.menu.Update(msg)
			return m, cmd
		case screenForm:
			return m.updateForm(msg)
		case screenTable:
			if key.Matches(msg, m.keys.Back) {
				return m.leaveResultScreen()
			}
			if key.Matches(msg, m.keys.Refresh) && m.lastAction != "" {
				return m.runQuickAction(m.lastAction, m.lastValues)
			}
			var cmd tea.Cmd
			m.table, cmd = m.table.Update(msg)
			return m, cmd
		case screenLog:
			if key.Matches(msg, m.keys.Back) {
				return m.leaveResultScreen()
			}
		}
	case spinner.TickMsg:
		if m.busy {
			var cmd tea.Cmd
			m.spinner, cmd = m.spinner.Update(msg)
			return m, cmd
		}
		return m, nil
	case actionResultMsg:
		m.busy = false
		if msg.err != nil {
			m.screen = screenLog
			m.logTitle = msg.title + " — error"
			m.logOutput = msg.err.Error()
			m.status = "Command failed"
			return m, nil
		}
		if msg.mode == viewTable {
			m.screen = screenTable
			m.setTable(msg.rows)
			m.status = "Loaded results"
			return m, nil
		}
		m.rememberSuccessfulActionSelection()
		if m.lastAction == actionDisableSelectedUser {
			m.selectedUserActive = false
		}
		if m.lastAction == actionEnableSelectedUser {
			m.selectedUserActive = true
		}
		m.screen = screenLog
		m.logTitle = msg.title
		m.logOutput = msg.log
		m.status = "Done"
		return m, nil
	}
	return m, nil
}

func (m model) leaveResultScreen() (model, tea.Cmd) {
	m.screen = screenMenu
	if m.lastAction == actionDeleteSelectedDomain {
		m.selectedDomain = ""
		m.selectedDomainActive = false
		m.selectedUser = ""
		m.selectedUserActive = false
		if len(m.menuStack) > 0 {
			prev := m.menuStack[len(m.menuStack)-1]
			m.menuStack = m.menuStack[:len(m.menuStack)-1]
			m.setMenu(prev)
			m.status = fmt.Sprintf("Back to %s", m.menuLabel(prev))
			return m, nil
		}
	}
	if m.lastAction == actionDeleteSelectedUser {
		m.selectedUser = ""
		m.selectedUserActive = false
		if len(m.menuStack) > 0 {
			prev := m.menuStack[len(m.menuStack)-1]
			m.menuStack = m.menuStack[:len(m.menuStack)-1]
			m.setMenu(prev)
			m.status = fmt.Sprintf("Back to %s", m.menuLabel(prev))
			return m, nil
		}
	}
	if m.lastAction == actionRenameSelectedUser {
		m.selectedUser = ""
		m.selectedUserActive = false
		if len(m.menuStack) > 0 {
			prev := m.menuStack[len(m.menuStack)-1]
			m.menuStack = m.menuStack[:len(m.menuStack)-1]
			m.setMenu(prev)
			m.status = fmt.Sprintf("Back to %s", m.menuLabel(prev))
			return m, nil
		}
	}
	m.setMenu(m.currentMenu)
	m.status = "Back to menu"
	return m, nil
}

func (m model) View() string {
	header := titleStyle.Render("Mail Admin TUI") + "\n" + subtitleStyle.Render("Postfix / Dovecot / PostgreSQL virtual mail manager")
	status := boxStyle.Width(resultBoxWidth(m.width)).Render(fmt.Sprintf("%s  %s", spinnerOrDot(m.busy, m.spinner.View()), m.status))
	content := ""
	boxWidth := resultBoxWidth(m.width)
	contentWidth := max(10, boxWidth-boxStyle.GetHorizontalFrameSize())
	if m.screen == screenMenu {
		if m.currentMenu == menuDomains {
			content = m.viewDomainsMenu()
		} else if m.currentMenu == menuUsers {
			content = m.viewUsersMenu()
		} else {
			content = m.menu.View()
		}
	} else if m.screen == screenForm {
		content = m.viewForm()
	} else if m.screen == screenTable {
		content = boxStyle.Copy().Width(boxWidth).Render(titleStyle.Render("Results") + "\n\n" + m.table.View())
	} else {
		content = boxStyle.Copy().Width(boxWidth).Render(titleStyle.Render(m.logTitle) + "\n\n" + hardWrapText(m.logOutput, contentWidth))
	}
	helpView := m.help.ShortHelpView([]key.Binding{m.keys.Enter, m.keys.Back, m.keys.Refresh, m.keys.Tab, m.keys.Prev, m.keys.Run, m.keys.Password, m.keys.Quit})
	return appPadding.Render(lipgloss.JoinVertical(lipgloss.Left, header, "", status, "", content, "", mutedStyle.Render(helpView)))
}

func (m model) startAction(action actionID, presetValues []string) (model, tea.Cmd) {
	spec := specs()[action]
	m.actionValues = cloneStrings(presetValues)
	if len(spec.Fields) == 0 {
		return m.runQuickAction(action, presetValues)
	}
	m.screen = screenForm
	m.formAction = action
	m.formTitle = spec.Title
	m.formDesc = spec.Description
	m.fields = spec.Fields
	m.inputs = make([]textinput.Model, len(spec.Fields))
	m.focusIndex = 0
	m.showSecret = map[int]bool{}
	for i, f := range spec.Fields {
		ti := textinput.New()
		ti.Placeholder = f.placeholder
		ti.CharLimit = 256
		ti.Width = max(20, m.width-24)
		ti.EchoMode = textinput.EchoNormal
		if f.secret {
			ti.EchoMode = textinput.EchoPassword
			ti.EchoCharacter = '•'
		}
		m.inputs[i] = ti
	}
	if len(m.inputs) > 0 {
		m.inputs[0].Focus()
	}
	m.status = "Fill the form and press Ctrl+S"
	return m, textinput.Blink
}

func (m model) runQuickAction(action actionID, values []string) (model, tea.Cmd) {
	spec := specs()[action]
	m.busy = true
	m.status = "Running..."
	m.lastAction = action
	m.lastValues = cloneStrings(values)
	return m, tea.Batch(m.spinner.Tick, runAction(spec.Title, m.app, spec.Action, values))
}

func (m model) updateForm(msg tea.KeyMsg) (tea.Model, tea.Cmd) {
	spec := specs()[m.formAction]
	switch {
	case key.Matches(msg, m.keys.Back):
		m.screen = screenMenu
		m.actionValues = nil
		m.status = "Canceled"
		return m, nil
	case key.Matches(msg, m.keys.Password):
		idx := m.focusIndex
		if idx >= 0 && idx < len(m.fields) && m.fields[idx].secret {
			m.showSecret[idx] = !m.showSecret[idx]
			if m.showSecret[idx] {
				m.inputs[idx].EchoMode = textinput.EchoNormal
			} else {
				m.inputs[idx].EchoMode = textinput.EchoPassword
				m.inputs[idx].EchoCharacter = '•'
			}
		}
		return m, nil
	case key.Matches(msg, m.keys.Tab):
		m.nextField()
		return m, nil
	case key.Matches(msg, m.keys.Prev):
		m.prevField()
		return m, nil
	case key.Matches(msg, m.keys.Run):
		return m.submitForm(spec)
	case key.Matches(msg, m.keys.Enter):
		if m.focusIndex == len(m.inputs)-1 {
			return m.submitForm(spec)
		}
		m.nextField()
		return m, nil
	}
	var cmds []tea.Cmd
	for i := range m.inputs {
		if i == m.focusIndex {
			var cmd tea.Cmd
			m.inputs[i], cmd = m.inputs[i].Update(msg)
			cmds = append(cmds, cmd)
		}
	}
	return m, tea.Batch(cmds...)
}

func (m *model) nextField() {
	if len(m.inputs) == 0 {
		return
	}
	m.inputs[m.focusIndex].Blur()
	m.focusIndex = (m.focusIndex + 1) % len(m.inputs)
	m.inputs[m.focusIndex].Focus()
}

func (m *model) prevField() {
	if len(m.inputs) == 0 {
		return
	}
	m.inputs[m.focusIndex].Blur()
	m.focusIndex--
	if m.focusIndex < 0 {
		m.focusIndex = len(m.inputs) - 1
	}
	m.inputs[m.focusIndex].Focus()
}

func (m model) submitForm(spec commandSpec) (model, tea.Cmd) {
	values := cloneStrings(m.actionValues)
	for i := range m.inputs {
		value := strings.TrimSpace(m.inputs[i].Value())
		if spec.Fields[i].required && value == "" {
			m.status = fmt.Sprintf("Field '%s' is required", spec.Fields[i].label)
			return m, nil
		}
		values = append(values, value)
	}
	m.busy = true
	m.status = "Running..."
	m.lastAction = spec.RefreshAction
	m.lastValues = cloneStrings(values)
	return m, tea.Batch(m.spinner.Tick, runAction(spec.Title, m.app, spec.Action, values))
}

func (m *model) setTable(rows [][]string) {
	if len(rows) == 0 {
		m.table.SetRows(nil)
		m.table.SetColumns([]table.Column{{Title: "Output", Width: resultTableColumnBudget(m.width, 1)}})
		m.table.SetRows([]table.Row{{"No data"}})
		return
	}
	headers := rows[0]
	data := rows[1:]
	cols := make([]table.Column, 0, len(headers))
	widths := distributeColumnWidths(resultTableColumnBudget(m.width, len(headers)), make([]int, len(headers)), equalWeights(len(headers)))
	for i, h := range headers {
		if widths[i] == 0 {
			widths[i] = 1
		}
		cols = append(cols, table.Column{Title: h, Width: widths[i]})
	}
	tr := make([]table.Row, 0, len(data))
	for _, r := range data {
		tr = append(tr, table.Row(r))
	}
	m.table.SetRows(nil)
	m.table.SetColumns(cols)
	m.table.SetRows(tr)
}

func (m model) viewForm() string {
	var b strings.Builder
	b.WriteString(titleStyle.Render(m.formTitle))
	b.WriteString("\n")
	b.WriteString(subtitleStyle.Render(m.formDesc))
	b.WriteString("\n\n")
	for i, input := range m.inputs {
		label := m.fields[i].label
		if m.fields[i].required {
			label += " *"
		}
		if m.fields[i].secret {
			if m.showSecret[i] {
				label += " (visible)"
			} else {
				label += " (hidden)"
			}
		}
		b.WriteString(inputLabel.Render(label))
		b.WriteString("\n")
		b.WriteString(input.View())
		b.WriteString("\n\n")
	}
	b.WriteString(mutedStyle.Render("Ctrl+S to run, Tab/Shift+Tab to navigate, Ctrl+P to toggle password visibility"))
	return boxStyle.Render(b.String())
}

func runAction(title string, app *App, fn func(context.Context, *App, []string) (viewMode, string, [][]string, error), values []string) tea.Cmd {
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		mode, log, rows, err := fn(ctx, app, values)
		return actionResultMsg{title: title, mode: mode, log: log, rows: rows, err: err}
	}
}

func specs() map[actionID]commandSpec {
	return map[actionID]commandSpec{
		actionViewSettings: {
			Title:         "Configuration",
			Description:   "Show current database and mail storage settings",
			RefreshAction: actionViewSettings,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				passwordState := "(not set)"
				if strings.TrimSpace(app.cfg.DBPass) != "" {
					passwordState = "(set)"
				}
				rows := [][]string{
					{"Field", "Value"},
					{"DB host", app.cfg.DBHost},
					{"DB port", app.cfg.DBPort},
					{"DB name", app.cfg.DBName},
					{"DB user", app.cfg.DBUser},
					{"DB password", passwordState},
					{"Mail root", app.cfg.VmailRoot},
					{"Vmail UID", fmt.Sprintf("%d", app.cfg.VmailUID)},
					{"Vmail GID", fmt.Sprintf("%d", app.cfg.VmailGID)},
					{"MX host", app.cfg.MXHost},
					{"DKIM selector", app.cfg.DKIMSelector},
					{"DKIM bits", fmt.Sprintf("%d", app.cfg.DKIMBits)},
					{"DKIM keys root", app.cfg.DKIMKeysRoot},
					{"DKIM KeyTable", app.cfg.DKIMKeyTable},
					{"DKIM SigningTable", app.cfg.DKIMSigningTable},
					{"DKIM TrustedHosts", app.cfg.DKIMTrustedHosts},
					{"DKIM user", app.cfg.DKIMUser},
					{"DKIM group", app.cfg.DKIMGroup},
					{"DKIM reload cmd", app.cfg.DKIMReloadCmd},
					{"DNS SPF", app.cfg.DNSSPF},
					{"DNS DMARC", app.cfg.DNSDMARC},
				}
				return viewTable, "", rows, nil
			},
		},
		actionShowSelectedDomainDNS: {
			Title:         "DNS records",
			Description:   "Show MX, SPF, DKIM and DMARC records for the selected domain",
			RefreshAction: actionShowSelectedDomainDNS,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				dns, err := app.DomainDNS(ctx, v[0])
				if err != nil {
					return viewLog, "", nil, err
				}
				return viewLog, dns.LogString(), nil, nil
			},
		},
		actionDeleteSelectedDomain: {
			Title:       "Delete domain",
			Description: "Delete the selected virtual domain",
			Fields: []formField{
				{label: "Confirm domain", placeholder: "type domain name", required: true},
			},
			RefreshAction: actionDeleteSelectedDomain,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				if err := confirmDomain(v[0], v[1]); err != nil {
					return viewLog, "", nil, err
				}
				log, err := deleteDomainAndCleanup(ctx, app, v[0])
				if err != nil {
					return viewLog, "", nil, err
				}
				return viewLog, log, nil, nil
			},
		},
		actionAddDomainUser: {
			Title:       "Add user",
			Description: "Create a mailbox user in the selected domain",
			Fields: []formField{
				{label: "Local part or email", placeholder: "user", required: true},
				{label: "Password", placeholder: "Enter password", required: true, secret: true},
			},
			RefreshAction: actionListDomainUsers,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				email, err := scopedEmail(v[1], v[0])
				if err != nil {
					return viewLog, "", nil, err
				}
				log, err := addUserAndCreateMaildir(ctx, app, email, "", v[2])
				if err != nil {
					return viewLog, "", nil, err
				}
				return viewLog, log, nil, nil
			},
		},
		actionShowSelectedUser: {
			Title:         "Show user",
			Description:   "Show mailbox details for the selected user",
			RefreshAction: actionShowSelectedUser,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				u, err := app.ShowUser(ctx, v[0])
				if err != nil {
					return viewTable, "", nil, err
				}
				rows := [][]string{{"Field", "Value"},
					{"ID", fmt.Sprintf("%d", u.ID)},
					{"Email", u.Email},
					{"Domain", u.Domain},
					{"Mailbox", u.Mailbox},
					{"Active", fmt.Sprintf("%t", u.Active)},
					{"Maildir", u.Maildir},
					{"Maildir exists", fmt.Sprintf("%t", u.Exists)},
				}
				return viewTable, "", rows, nil
			},
		},
		actionSetSelectedUserPassword: {
			Title:       "Set password",
			Description: "Update password for the selected user",
			Fields: []formField{
				{label: "New password", placeholder: "Enter password", required: true, secret: true},
			},
			RefreshAction: actionShowSelectedUser,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				err := app.SetPassword(ctx, v[0], v[1])
				return viewLog, fmt.Sprintf("Password updated: %s", v[0]), nil, err
			},
		},
		actionDisableSelectedUser: {
			Title:         "Disable user",
			Description:   "Deactivate the selected mailbox user",
			RefreshAction: actionShowSelectedUser,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				err := app.SetUserActive(ctx, v[0], false)
				return viewLog, fmt.Sprintf("Disabled user: %s", v[0]), nil, err
			},
		},
		actionEnableSelectedUser: {
			Title:         "Enable user",
			Description:   "Activate the selected mailbox user",
			RefreshAction: actionShowSelectedUser,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				err := app.SetUserActive(ctx, v[0], true)
				return viewLog, fmt.Sprintf("Enabled user: %s", v[0]), nil, err
			},
		},
		actionDeleteSelectedUser: {
			Title:       "Delete user",
			Description: "Delete the selected mailbox user",
			Fields: []formField{
				{label: "Confirm email", placeholder: "user@example.com", required: true},
			},
			RefreshAction: actionDeleteSelectedUser,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				if err := confirmEmail(v[0], v[1]); err != nil {
					return viewLog, "", nil, err
				}
				err := app.DeleteUser(ctx, v[0])
				return viewLog, fmt.Sprintf("Deleted user: %s\nMaildir on disk was not removed automatically.", v[0]), nil, err
			},
		},
		actionRenameSelectedUser: {
			Title:       "Rename user",
			Description: "Rename the selected mailbox user",
			Fields: []formField{
				{label: "New local part or email", placeholder: "newuser", required: true},
			},
			RefreshAction: actionShowSelectedUser,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				newEmail, err := scopedEmail(v[2], v[0])
				if err != nil {
					return viewLog, "", nil, err
				}
				err = app.RenameUser(ctx, v[1], newEmail, "")
				return viewLog, fmt.Sprintf("Renamed user: %s -> %s", v[1], newEmail), nil, err
			},
		},
		actionListDomainAliases: {
			Title:         "List aliases",
			Description:   "Show aliases for the selected domain",
			RefreshAction: actionListDomainAliases,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				aliases, err := app.ListAliasesByDomain(ctx, v[0])
				if err != nil {
					return viewTable, "", nil, err
				}
				rows := [][]string{{"ID", "Source", "Destination", "Active"}}
				for _, a := range aliases {
					rows = append(rows, []string{fmt.Sprintf("%d", a.ID), a.Source, a.Destination, fmt.Sprintf("%t", a.Active)})
				}
				return viewTable, "", rows, nil
			},
		},
		actionAddDomainAlias: {
			Title:       "Add alias",
			Description: "Create an alias in the selected domain",
			Fields: []formField{
				{label: "Source local part or email", placeholder: "info", required: true},
				{label: "Destination email", placeholder: "user@example.com", required: true},
			},
			RefreshAction: actionListDomainAliases,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				source, err := scopedAliasSource(v[1], v[0])
				if err != nil {
					return viewLog, "", nil, err
				}
				if strings.HasPrefix(source, "@") {
					return viewLog, "", nil, errors.New("use 'Add catch-all' for catch-all aliases")
				}
				err = app.AddAlias(ctx, source, v[2])
				return viewLog, fmt.Sprintf("Added alias: %s -> %s", source, v[2]), nil, err
			},
		},
		actionDeleteDomainAlias: {
			Title:         "Delete alias",
			Description:   "Delete an alias from the selected domain",
			Fields:        []formField{{label: "Source local part, email or @", placeholder: "info", required: true}},
			RefreshAction: actionDeleteDomainAlias,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				source, err := scopedAliasSource(v[1], v[0])
				if err != nil {
					return viewLog, "", nil, err
				}
				err = app.DeleteAlias(ctx, source)
				return viewLog, fmt.Sprintf("Deleted alias: %s", source), nil, err
			},
		},
		actionAddDomainCatchall: {
			Title:         "Add catch-all",
			Description:   "Create a catch-all alias for the selected domain",
			Fields:        []formField{{label: "Destination email", placeholder: "user@example.com", required: true}},
			RefreshAction: actionListDomainAliases,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				err := app.AddCatchAll(ctx, v[0], v[1])
				return viewLog, fmt.Sprintf("Added catch-all: @%s -> %s", v[0], v[1]), nil, err
			},
		},
		actionAddDomain: {
			Title:         "Add domain",
			Description:   "Create a virtual domain",
			Fields:        []formField{{label: "Domain", placeholder: "example.com", required: true}},
			RefreshAction: actionListDomains,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				domain := normalizeDomain(v[0])
				log, err := provisionDomain(ctx, app, domain)
				if err != nil {
					return viewLog, "", nil, err
				}
				return viewLog, log, nil, nil
			},
		},
		actionListDomains: {
			Title:         "List domains",
			Description:   "Show all domains",
			RefreshAction: actionListDomains,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				items, err := app.ListDomains(ctx)
				if err != nil {
					return viewTable, "", nil, err
				}
				rows := [][]string{{"ID", "Domain", "Active"}}
				for _, d := range items {
					rows = append(rows, []string{fmt.Sprintf("%d", d.ID), d.Name, fmt.Sprintf("%t", d.Active)})
				}
				return viewTable, "", rows, nil
			},
		},
		actionAddUser: {
			Title:       "Add user",
			Description: "Create a mailbox user",
			Fields: []formField{
				{label: "Email", placeholder: "user@example.com", required: true},
				{label: "Password", placeholder: "Enter password", required: true, secret: true},
			},
			RefreshAction: actionListUsers,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				log, err := addUserAndCreateMaildir(ctx, app, v[0], "", v[1])
				if err != nil {
					return viewLog, "", nil, err
				}
				return viewLog, log, nil, nil
			},
		},
		actionSetPassword: {
			Title:       "Set password",
			Description: "Update mailbox password",
			Fields: []formField{
				{label: "Email", placeholder: "user@example.com", required: true},
				{label: "New password", placeholder: "Enter password", required: true, secret: true},
			},
			RefreshAction: actionShowUser,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				err := app.SetPassword(ctx, v[0], v[1])
				return viewLog, fmt.Sprintf("Password updated: %s", v[0]), nil, err
			},
		},
		actionDisableUser: {
			Title:         "Disable user",
			Description:   "Deactivate a mailbox user",
			Fields:        []formField{{label: "Email", placeholder: "user@example.com", required: true}},
			RefreshAction: actionListUsers,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				err := app.SetUserActive(ctx, v[0], false)
				return viewLog, fmt.Sprintf("Disabled user: %s", v[0]), nil, err
			},
		},
		actionEnableUser: {
			Title:         "Enable user",
			Description:   "Activate a mailbox user",
			Fields:        []formField{{label: "Email", placeholder: "user@example.com", required: true}},
			RefreshAction: actionListUsers,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				err := app.SetUserActive(ctx, v[0], true)
				return viewLog, fmt.Sprintf("Enabled user: %s", v[0]), nil, err
			},
		},
		actionListUsers: {
			Title:         "List users",
			Description:   "Show all users or only one domain",
			Fields:        []formField{{label: "Domain (optional)", placeholder: "example.com"}},
			RefreshAction: actionListUsers,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				users, err := app.ListUsers(ctx, v[0])
				if err != nil {
					return viewTable, "", nil, err
				}
				rows := [][]string{{"ID", "Email", "Domain", "Mailbox", "Active", "Maildir Exists"}}
				for _, u := range users {
					rows = append(rows, []string{
						fmt.Sprintf("%d", u.ID), u.Email, u.Domain, u.Mailbox,
						fmt.Sprintf("%t", u.Active), fmt.Sprintf("%t", u.Exists),
					})
				}
				return viewTable, "", rows, nil
			},
		},
		actionAddAlias: {
			Title:       "Add alias",
			Description: "Create a virtual alias",
			Fields: []formField{
				{label: "Source", placeholder: "info@example.com", required: true},
				{label: "Destination", placeholder: "user@example.com", required: true},
			},
			RefreshAction: actionListAliases,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				err := app.AddAlias(ctx, v[0], v[1])
				return viewLog, fmt.Sprintf("Added alias: %s -> %s", v[0], v[1]), nil, err
			},
		},
		actionListAliases: {
			Title:         "List aliases",
			Description:   "Show all aliases",
			RefreshAction: actionListAliases,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				aliases, err := app.ListAliases(ctx)
				if err != nil {
					return viewTable, "", nil, err
				}
				rows := [][]string{{"ID", "Domain", "Source", "Destination", "Active"}}
				for _, a := range aliases {
					rows = append(rows, []string{fmt.Sprintf("%d", a.ID), a.Domain, a.Source, a.Destination, fmt.Sprintf("%t", a.Active)})
				}
				return viewTable, "", rows, nil
			},
		},
		actionDeleteAlias: {
			Title:         "Delete alias",
			Description:   "Delete alias by source",
			Fields:        []formField{{label: "Source", placeholder: "info@example.com", required: true}},
			RefreshAction: actionListAliases,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				err := app.DeleteAlias(ctx, v[0])
				return viewLog, fmt.Sprintf("Deleted alias: %s", v[0]), nil, err
			},
		},
		actionDeleteUser: {
			Title:       "Delete user",
			Description: "Delete mailbox user from DB",
			Fields: []formField{
				{label: "Email", placeholder: "user@example.com", required: true},
				{label: "Confirm email", placeholder: "user@example.com", required: true},
			},
			RefreshAction: actionListUsers,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				email := normalizeEmail(v[0])
				if err := confirmEmail(email, v[1]); err != nil {
					return viewLog, "", nil, err
				}
				err := app.DeleteUser(ctx, email)
				return viewLog, fmt.Sprintf("Deleted user: %s\nMaildir on disk was not removed automatically.", email), nil, err
			},
		},
		actionAddCatchall: {
			Title:       "Add catch-all",
			Description: "Create @domain -> destination alias",
			Fields: []formField{
				{label: "Domain", placeholder: "example.com", required: true},
				{label: "Destination", placeholder: "user@example.com", required: true},
			},
			RefreshAction: actionListAliases,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				err := app.AddCatchAll(ctx, v[0], v[1])
				return viewLog, fmt.Sprintf("Added catch-all: @%s -> %s", v[0], v[1]), nil, err
			},
		},
		actionDeleteDomain: {
			Title:       "Delete domain",
			Description: "Delete virtual domain",
			Fields: []formField{
				{label: "Domain", placeholder: "example.com", required: true},
				{label: "Confirm domain", placeholder: "example.com", required: true},
			},
			RefreshAction: actionListDomains,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				domain := normalizeDomain(v[0])
				if err := confirmDomain(domain, v[1]); err != nil {
					return viewLog, "", nil, err
				}
				err := app.DeleteDomain(ctx, domain)
				return viewLog, fmt.Sprintf("Deleted domain: %s", domain), nil, err
			},
		},
		actionRenameUser: {
			Title:       "Rename user",
			Description: "Rename email",
			Fields: []formField{
				{label: "Old email", placeholder: "old@example.com", required: true},
				{label: "New email", placeholder: "new@example.com", required: true},
			},
			RefreshAction: actionListUsers,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				err := app.RenameUser(ctx, v[0], v[1], "")
				return viewLog, fmt.Sprintf("Renamed user: %s -> %s", v[0], v[1]), nil, err
			},
		},
		actionShowUser: {
			Title:         "Show user",
			Description:   "Show mailbox details",
			Fields:        []formField{{label: "Email", placeholder: "user@example.com", required: true}},
			RefreshAction: actionShowUser,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				u, err := app.ShowUser(ctx, v[0])
				if err != nil {
					return viewTable, "", nil, err
				}
				rows := [][]string{{"Field", "Value"},
					{"ID", fmt.Sprintf("%d", u.ID)},
					{"Email", u.Email},
					{"Domain", u.Domain},
					{"Mailbox", u.Mailbox},
					{"Active", fmt.Sprintf("%t", u.Active)},
					{"Maildir", u.Maildir},
					{"Maildir exists", fmt.Sprintf("%t", u.Exists)},
				}
				return viewTable, "", rows, nil
			},
		},
	}
}

func spinnerOrDot(busy bool, sp string) string {
	if busy {
		return sp
	}
	return okStyle.Render("•")
}

func max(a, b int) int {
	if a > b {
		return a
	}
	return b
}

func main() {
	cfg, err := loadConfig()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to load config: %v\n", err)
		os.Exit(1)
	}
	if strings.TrimSpace(cfg.DBPass) == "" {
		fmt.Fprintln(os.Stderr, "MAIL_DB_PASSWORD is required")
		os.Exit(1)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	app, err := newApp(ctx, cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to connect to database: %v\n", err)
		os.Exit(1)
	}
	defer app.Close()

	p := tea.NewProgram(initialModel(app), tea.WithAltScreen())
	if _, err := p.Run(); err != nil {
		fmt.Fprintf(os.Stderr, "fatal: %v\n", err)
		os.Exit(1)
	}
}
