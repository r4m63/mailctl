package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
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
//   create Maildir manually
//
// Assumptions:
// - PostgreSQL schema matches the one you already created.
// - Dovecot uses SHA512-CRYPT passwords.
// - virtual_users.mailbox stores paths like: domain/user
// - Mail storage root defaults to /var/vmail
// - vmail uid/gid defaults to 5000/5000
//
// Environment variables (.env next to the binary):
//   MAIL_DB_HOST=127.0.0.1
//   MAIL_DB_PORT=5432
//   MAIL_DB_NAME=mailserver
//   MAIL_DB_USER=mailuser
//   MAIL_DB_PASSWORD=...
//   MAIL_VMAIL_ROOT=/var/vmail
//   MAIL_VMAIL_UID=5000
//   MAIL_VMAIL_GID=5000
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
	DBHost    string
	DBPort    string
	DBName    string
	DBUser    string
	DBPass    string
	VmailRoot string
	VmailUID  int
	VmailGID  int
}

func loadConfig() (Config, error) {
	if err := loadDotEnvFromExecutableDir(); err != nil {
		return Config{}, err
	}

	return Config{
		DBHost:    envOr("MAIL_DB_HOST", "127.0.0.1"),
		DBPort:    envOr("MAIL_DB_PORT", "5432"),
		DBName:    envOr("MAIL_DB_NAME", "mailserver"),
		DBUser:    envOr("MAIL_DB_USER", "mailuser"),
		DBPass:    envOr("MAIL_DB_PASSWORD", ""),
		VmailRoot: envOr("MAIL_VMAIL_ROOT", "/var/vmail"),
		VmailUID:  envOrInt("MAIL_VMAIL_UID", 5000),
		VmailGID:  envOrInt("MAIL_VMAIL_GID", 5000),
	}, nil
}

func loadDotEnvFromExecutableDir() error {
	execPath, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}

	envPath := filepath.Join(filepath.Dir(execPath), ".env")
	file, err := os.Open(envPath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("open %s: %w", envPath, err)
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
			return fmt.Errorf("parse %s:%d: %w", envPath, lineNo, err)
		}
		if key == "" || os.Getenv(key) != "" {
			continue
		}
		if err := os.Setenv(key, value); err != nil {
			return fmt.Errorf("set %s from %s: %w", key, envPath, err)
		}
	}

	if err := scanner.Err(); err != nil {
		return fmt.Errorf("read %s: %w", envPath, err)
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

func (a *App) AddDomain(ctx context.Context, domain string) error {
	if err := validateDomain(domain); err != nil {
		return err
	}
	_, err := a.db.ExecContext(ctx, `
		INSERT INTO virtual_domains (name, active)
		VALUES ($1, true)
	`, domain)
	return err
}

func (a *App) DeleteDomain(ctx context.Context, domain string) error {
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

func (a *App) AddUser(ctx context.Context, email, mailboxPath, plainPassword string) error {
	if err := validateEmail(email); err != nil {
		return err
	}
	if strings.TrimSpace(plainPassword) == "" {
		return errors.New("password is required")
	}
	local, domain := splitEmail(email)
	if mailboxPath == "" {
		mailboxPath = filepath.ToSlash(filepath.Join(domain, local))
	}
	hash, err := hashPasswordSHA512Crypt(plainPassword)
	if err != nil {
		return err
	}

	_, err = a.db.ExecContext(ctx, `
		INSERT INTO virtual_users (domain_id, email, password, mailbox, active)
		VALUES (
			(SELECT id FROM virtual_domains WHERE name = $1),
			$2,
			$3,
			$4,
			true
		)
	`, domain, email, hash, mailboxPath)
	if err != nil {
		return err
	}
	return nil
}

func (a *App) RenameUser(ctx context.Context, oldEmail, newEmail, newMailbox string) error {
	if err := validateEmail(oldEmail); err != nil {
		return err
	}
	if err := validateEmail(newEmail); err != nil {
		return err
	}
	_, newDomain := splitEmail(newEmail)
	if newMailbox == "" {
		var oldMailbox string
		if err := a.db.QueryRowContext(ctx, `SELECT mailbox FROM virtual_users WHERE email = $1`, oldEmail).Scan(&oldMailbox); err != nil {
			return err
		}
		newMailbox = oldMailbox
	}
	res, err := a.db.ExecContext(ctx, `
		UPDATE virtual_users
		SET domain_id = (SELECT id FROM virtual_domains WHERE name = $1),
			email = $2,
			mailbox = $3
		WHERE email = $4
	`, newDomain, newEmail, newMailbox, oldEmail)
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
	domain := aliasDomain(source)
	_, err := a.db.ExecContext(ctx, `
		INSERT INTO virtual_aliases (domain_id, source, destination, active)
		VALUES (
			(SELECT id FROM virtual_domains WHERE name = $1),
			$2,
			$3,
			true
		)
	`, domain, source, destination)
	return err
}

func (a *App) DeleteAlias(ctx context.Context, source string) error {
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
	if err := validateDomain(domain); err != nil {
		return err
	}
	if err := validateEmail(destination); err != nil {
		return err
	}
	return a.AddAlias(ctx, "@"+domain, destination)
}

func (a *App) MkdirMaildir(ctx context.Context, email string) (string, error) {
	u, err := a.ShowUser(ctx, email)
	if err != nil {
		return "", err
	}
	path := u.Maildir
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
		if err := os.MkdirAll(p, 0750); err != nil {
			return "", err
		}
	}
	if err := walkChown(path, a.cfg.VmailUID, a.cfg.VmailGID); err != nil {
		return "", err
	}
	return path, nil
}

func walkChown(root string, uid, gid int) error {
	return filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		return os.Chown(path, uid, gid)
	})
}

var (
	emailRe  = regexp.MustCompile(`^[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}$`)
	domainRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.\-]*\.[A-Za-z]{2,}$`)
)

func validateEmail(email string) error {
	email = strings.TrimSpace(email)
	if !emailRe.MatchString(email) {
		return fmt.Errorf("invalid email: %s", email)
	}
	return nil
}

func validateDomain(domain string) error {
	domain = strings.TrimSpace(domain)
	if !domainRe.MatchString(domain) {
		return fmt.Errorf("invalid domain: %s", domain)
	}
	return nil
}

func validateAliasSource(source string) error {
	source = strings.TrimSpace(source)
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

func aliasDomain(source string) string {
	if strings.HasPrefix(source, "@") {
		return strings.TrimPrefix(source, "@")
	}
	_, d := splitEmail(source)
	return d
}

func scopedEmail(input, domain string) (string, error) {
	input = strings.TrimSpace(input)
	domain = strings.TrimSpace(domain)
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
	input = strings.TrimSpace(input)
	domain = strings.TrimSpace(domain)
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
	mailbox := strings.TrimSpace(mailboxPath)
	if mailbox != "" {
		return mailbox
	}
	local, domain := splitEmail(email)
	return filepath.ToSlash(filepath.Join(domain, local))
}

func addUserAndCreateMaildir(ctx context.Context, app *App, email, mailboxPath, plainPassword string) (string, error) {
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
	menuAliases  menuID = "aliases"
	menuSettings menuID = "settings"
)

type actionID string

const (
	actionViewSettings          actionID = "view_settings"
	actionAddDomain             actionID = "add_domain"
	actionListDomains           actionID = "list_domains"
	actionAddUser               actionID = "add_user"
	actionSetPassword           actionID = "set_password"
	actionDisableUser           actionID = "disable_user"
	actionEnableUser            actionID = "enable_user"
	actionListUsers             actionID = "list_users"
	actionAddAlias              actionID = "add_alias"
	actionListAliases           actionID = "list_aliases"
	actionDeleteAlias           actionID = "delete_alias"
	actionDeleteUser            actionID = "delete_user"
	actionAddCatchall           actionID = "add_catchall"
	actionDeleteDomain          actionID = "delete_domain"
	actionRenameUser            actionID = "rename_user"
	actionShowUser              actionID = "show_user"
	actionDeleteSelectedDomain  actionID = "delete_selected_domain"
	actionListDomainUsers       actionID = "list_domain_users"
	actionAddDomainUser         actionID = "add_domain_user"
	actionShowDomainUser        actionID = "show_domain_user"
	actionSetDomainUserPassword actionID = "set_domain_user_password"
	actionDisableDomainUser     actionID = "disable_domain_user"
	actionEnableDomainUser      actionID = "enable_domain_user"
	actionDeleteDomainUser      actionID = "delete_domain_user"
	actionRenameDomainUser      actionID = "rename_domain_user"
	actionListDomainAliases     actionID = "list_domain_aliases"
	actionAddDomainAlias        actionID = "add_domain_alias"
	actionDeleteDomainAlias     actionID = "delete_domain_alias"
	actionAddDomainCatchall     actionID = "add_domain_catchall"
)

type menuItem struct {
	title        string
	description  string
	action       actionID
	nextMenu     menuID
	actionValues []string
	domainName   string
	domainActive bool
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

func initialModel(app *App) model {
	sp := spinner.New()
	sp.Spinner = spinner.Dot

	tbl := table.New(
		table.WithColumns([]table.Column{{Title: "Output", Width: 80}}),
		table.WithRows(nil),
		table.WithFocused(true),
	)
	styles := table.DefaultStyles()
	styles.Header = styles.Header.Foreground(lipgloss.Color("212")).Bold(true)
	styles.Selected = styles.Selected.Foreground(lipgloss.Color("230")).Background(lipgloss.Color("62")).Bold(true)
	tbl.SetStyles(styles)

	m := model{
		app:        app,
		screen:     screenMenu,
		table:      tbl,
		help:       help.New(),
		spinner:    sp,
		keys:       defaultKeyMap(),
		status:     "Ready",
		showSecret: map[int]bool{},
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

func (m model) itemsForMenu(id menuID) []list.Item {
	switch id {
	case menuDomains:
		items := []list.Item{
			menuItem{title: "Add domain", description: "Create a new virtual domain", action: actionAddDomain},
		}
		domains, err := m.loadDomains()
		if err != nil {
			return append(items, menuItem{title: "Failed to load domains", description: err.Error()})
		}
		if len(domains) == 0 {
			return append(items, menuItem{title: "No domains yet", description: "Use 'Add domain' to create the first domain"})
		}
		for _, d := range domains {
			state := "active"
			if !d.Active {
				state = "inactive"
			}
			items = append(items, menuItem{
				title:        d.Name,
				description:  fmt.Sprintf("Open domain (%s)", state),
				nextMenu:     menuDomain,
				domainName:   d.Name,
				domainActive: d.Active,
			})
		}
		return items
	case menuDomain:
		state := "Active"
		if !m.selectedDomainActive {
			state = "Inactive"
		}
		return []list.Item{
			menuItem{title: "Users", description: fmt.Sprintf("Manage users in %s", m.selectedDomain), nextMenu: menuUsers},
			menuItem{title: "Aliases", description: fmt.Sprintf("Manage aliases in %s", m.selectedDomain), nextMenu: menuAliases},
			menuItem{title: "Delete domain", description: fmt.Sprintf("Remove this domain (%s)", state), action: actionDeleteSelectedDomain, actionValues: []string{m.selectedDomain}},
		}
	case menuUsers:
		return []list.Item{
			menuItem{title: "List users", description: "Show users only for this domain", action: actionListDomainUsers, actionValues: []string{m.selectedDomain}},
			menuItem{title: "Add user", description: "Create a mailbox user in this domain", action: actionAddDomainUser, actionValues: []string{m.selectedDomain}},
			menuItem{title: "Show user", description: "Show mailbox details in this domain", action: actionShowDomainUser, actionValues: []string{m.selectedDomain}},
			menuItem{title: "Set password", description: "Update password for a user in this domain", action: actionSetDomainUserPassword, actionValues: []string{m.selectedDomain}},
			menuItem{title: "Rename user", description: "Rename a user inside this domain", action: actionRenameDomainUser, actionValues: []string{m.selectedDomain}},
			menuItem{title: "Disable user", description: "Deactivate a mailbox user in this domain", action: actionDisableDomainUser, actionValues: []string{m.selectedDomain}},
			menuItem{title: "Enable user", description: "Activate a mailbox user in this domain", action: actionEnableDomainUser, actionValues: []string{m.selectedDomain}},
			menuItem{title: "Delete user", description: "Delete a mailbox user from this domain", action: actionDeleteDomainUser, actionValues: []string{m.selectedDomain}},
		}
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

func (m model) Init() tea.Cmd { return nil }

func (m model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		m.menu.SetSize(max(20, msg.Width-6), max(10, msg.Height-8))
		m.table.SetWidth(max(20, msg.Width-6))
		m.table.SetHeight(max(8, msg.Height-10))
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
			if key.Matches(msg, m.keys.Enter) {
				if item, ok := m.menu.SelectedItem().(menuItem); ok {
					if strings.TrimSpace(item.domainName) != "" {
						m.selectedDomain = item.domainName
						m.selectedDomainActive = item.domainActive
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
	status := boxStyle.Width(max(30, m.width-4)).Render(fmt.Sprintf("%s  %s", spinnerOrDot(m.busy, m.spinner.View()), m.status))
	content := ""
	if m.screen == screenMenu {
		content = m.menu.View()
	} else if m.screen == screenForm {
		content = m.viewForm()
	} else if m.screen == screenTable {
		content = boxStyle.Render(titleStyle.Render("Results") + "\n\n" + m.table.View())
	} else {
		content = boxStyle.Render(titleStyle.Render(m.logTitle) + "\n\n" + m.logOutput)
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
		m.table.SetColumns([]table.Column{{Title: "Output", Width: max(20, m.width-10)}})
		m.table.SetRows([]table.Row{{"No data"}})
		return
	}
	headers := rows[0]
	data := rows[1:]
	cols := make([]table.Column, 0, len(headers))
	width := max(12, (m.width-10)/max(1, len(headers)))
	for _, h := range headers {
		cols = append(cols, table.Column{Title: h, Width: width})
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
				}
				return viewTable, "", rows, nil
			},
		},
		actionDeleteSelectedDomain: {
			Title:         "Delete domain",
			Description:   "Delete the selected virtual domain",
			RefreshAction: actionDeleteSelectedDomain,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				err := app.DeleteDomain(ctx, v[0])
				return viewLog, fmt.Sprintf("Deleted domain: %s", v[0]), nil, err
			},
		},
		actionListDomainUsers: {
			Title:         "List users",
			Description:   "Show all users for the selected domain",
			RefreshAction: actionListDomainUsers,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				users, err := app.ListUsers(ctx, v[0])
				if err != nil {
					return viewTable, "", nil, err
				}
				rows := [][]string{{"ID", "Email", "Mailbox", "Active", "Maildir Exists"}}
				for _, u := range users {
					rows = append(rows, []string{
						fmt.Sprintf("%d", u.ID), u.Email, u.Mailbox,
						fmt.Sprintf("%t", u.Active), fmt.Sprintf("%t", u.Exists),
					})
				}
				return viewTable, "", rows, nil
			},
		},
		actionAddDomainUser: {
			Title:       "Add user",
			Description: "Create a mailbox user in the selected domain",
			Fields: []formField{
				{label: "Local part or email", placeholder: "user", required: true},
				{label: "Mailbox path (optional)", placeholder: "example.com/user"},
				{label: "Password", placeholder: "Enter password", required: true, secret: true},
			},
			RefreshAction: actionListDomainUsers,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				email, err := scopedEmail(v[1], v[0])
				if err != nil {
					return viewLog, "", nil, err
				}
				log, err := addUserAndCreateMaildir(ctx, app, email, v[2], v[3])
				if err != nil {
					return viewLog, "", nil, err
				}
				return viewLog, log, nil, nil
			},
		},
		actionShowDomainUser: {
			Title:         "Show user",
			Description:   "Show mailbox details for the selected domain",
			Fields:        []formField{{label: "Local part or email", placeholder: "user", required: true}},
			RefreshAction: actionShowDomainUser,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				email, err := scopedEmail(v[1], v[0])
				if err != nil {
					return viewTable, "", nil, err
				}
				u, err := app.ShowUser(ctx, email)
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
		actionSetDomainUserPassword: {
			Title:       "Set password",
			Description: "Update password for a user in the selected domain",
			Fields: []formField{
				{label: "Local part or email", placeholder: "user", required: true},
				{label: "New password", placeholder: "Enter password", required: true, secret: true},
			},
			RefreshAction: actionSetDomainUserPassword,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				email, err := scopedEmail(v[1], v[0])
				if err != nil {
					return viewLog, "", nil, err
				}
				err = app.SetPassword(ctx, email, v[2])
				return viewLog, fmt.Sprintf("Password updated: %s", email), nil, err
			},
		},
		actionDisableDomainUser: {
			Title:         "Disable user",
			Description:   "Deactivate a mailbox user in the selected domain",
			Fields:        []formField{{label: "Local part or email", placeholder: "user", required: true}},
			RefreshAction: actionDisableDomainUser,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				email, err := scopedEmail(v[1], v[0])
				if err != nil {
					return viewLog, "", nil, err
				}
				err = app.SetUserActive(ctx, email, false)
				return viewLog, fmt.Sprintf("Disabled user: %s", email), nil, err
			},
		},
		actionEnableDomainUser: {
			Title:         "Enable user",
			Description:   "Activate a mailbox user in the selected domain",
			Fields:        []formField{{label: "Local part or email", placeholder: "user", required: true}},
			RefreshAction: actionEnableDomainUser,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				email, err := scopedEmail(v[1], v[0])
				if err != nil {
					return viewLog, "", nil, err
				}
				err = app.SetUserActive(ctx, email, true)
				return viewLog, fmt.Sprintf("Enabled user: %s", email), nil, err
			},
		},
		actionDeleteDomainUser: {
			Title:         "Delete user",
			Description:   "Delete a mailbox user from the selected domain",
			Fields:        []formField{{label: "Local part or email", placeholder: "user", required: true}},
			RefreshAction: actionDeleteDomainUser,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				email, err := scopedEmail(v[1], v[0])
				if err != nil {
					return viewLog, "", nil, err
				}
				err = app.DeleteUser(ctx, email)
				return viewLog, fmt.Sprintf("Deleted user: %s\nMaildir on disk was not removed automatically.", email), nil, err
			},
		},
		actionRenameDomainUser: {
			Title:       "Rename user",
			Description: "Rename a user inside the selected domain",
			Fields: []formField{
				{label: "Old local part or email", placeholder: "olduser", required: true},
				{label: "New local part or email", placeholder: "newuser", required: true},
				{label: "New mailbox path (optional)", placeholder: "example.com/newuser"},
			},
			RefreshAction: actionRenameDomainUser,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				oldEmail, err := scopedEmail(v[1], v[0])
				if err != nil {
					return viewLog, "", nil, err
				}
				newEmail, err := scopedEmail(v[2], v[0])
				if err != nil {
					return viewLog, "", nil, err
				}
				err = app.RenameUser(ctx, oldEmail, newEmail, v[3])
				return viewLog, fmt.Sprintf("Renamed user: %s -> %s", oldEmail, newEmail), nil, err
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
				err := app.AddDomain(ctx, v[0])
				return viewLog, fmt.Sprintf("Added domain: %s", v[0]), nil, err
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
				{label: "Mailbox path (optional)", placeholder: "example.com/user"},
				{label: "Password", placeholder: "Enter password", required: true, secret: true},
			},
			RefreshAction: actionListUsers,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				log, err := addUserAndCreateMaildir(ctx, app, v[0], v[1], v[2])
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
			Title:         "Delete user",
			Description:   "Delete mailbox user from DB",
			Fields:        []formField{{label: "Email", placeholder: "user@example.com", required: true}},
			RefreshAction: actionListUsers,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				err := app.DeleteUser(ctx, v[0])
				return viewLog, fmt.Sprintf("Deleted user: %s\nMaildir on disk was not removed automatically.", v[0]), nil, err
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
			Title:         "Delete domain",
			Description:   "Delete virtual domain",
			Fields:        []formField{{label: "Domain", placeholder: "example.com", required: true}},
			RefreshAction: actionListDomains,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				err := app.DeleteDomain(ctx, v[0])
				return viewLog, fmt.Sprintf("Deleted domain: %s", v[0]), nil, err
			},
		},
		actionRenameUser: {
			Title:       "Rename user",
			Description: "Rename email and optionally mailbox path",
			Fields: []formField{
				{label: "Old email", placeholder: "old@example.com", required: true},
				{label: "New email", placeholder: "new@example.com", required: true},
				{label: "New mailbox path (optional)", placeholder: "example.com/newuser"},
			},
			RefreshAction: actionListUsers,
			Action: func(ctx context.Context, app *App, v []string) (viewMode, string, [][]string, error) {
				err := app.RenameUser(ctx, v[0], v[1], v[2])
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
