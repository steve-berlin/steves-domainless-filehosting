// Command dfs is a minimal, single-binary "Google-Drive-like" file host: user
// accounts, password+session auth, and server-side encryption at rest. It is the
// user-host sibling of the peer-to-peer steves-p2p-filehosting project.
//
// The operator drives the host locally with the CLI (useradd, ls, put, get,
// rm); end users sign in through the web UI / REST API to manage their own
// files. All file blobs are sealed under a per-data-dir master key, so a stolen
// disk yields ciphertext only.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"mime"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const defaultDataDir = "dfs-data"

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = cmdServe(os.Args[2:])
	case "useradd":
		err = cmdUserAdd(os.Args[2:])
	case "userdel":
		err = cmdUserDel(os.Args[2:])
	case "users":
		err = cmdUsers(os.Args[2:])
	case "put":
		err = cmdPut(os.Args[2:])
	case "get":
		err = cmdGet(os.Args[2:])
	case "ls":
		err = cmdLs(os.Args[2:])
	case "rm":
		err = cmdRm(os.Args[2:])
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", os.Args[1])
		usage()
		os.Exit(2)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `dfs — minimal user-host file host (server-side encrypted at rest)

Usage:
  dfs serve   [--addr :8443] [--public host:port] [--data DIR] [--http]
  dfs useradd <name> [--data DIR]        create an account (password via stdin or $DFS_PASSWORD)
  dfs userdel <name> [--data DIR]        delete an account and all its files
  dfs users          [--data DIR]        list accounts
  dfs put <file> --user <name> [--data DIR]   encrypt + store a file for a user
  dfs get <id> [-o out] [--data DIR]     decrypt a stored file to disk (or stdout)
  dfs ls   [--user name] [--data DIR]    list files (all, or one user's)
  dfs rm   <id> [--data DIR]             delete a file and its blob

The web UI (sign-in, upload, download, delete, public share links) is served by
'dfs serve' at https://<host>/.
`)
}

// dataFlag registers and returns a --data pointer on fs.
func dataFlag(fs *flag.FlagSet) *string {
	return fs.String("data", defaultDataDir, "data directory")
}

// parseArgs parses flags that may be interleaved with positional arguments
// (Go's flag package otherwise stops at the first positional), returning the
// positionals in order. Same helper as the reference project.
func parseArgs(fs *flag.FlagSet, args []string) []string {
	var positional []string
	for {
		fs.Parse(args)
		if fs.NArg() == 0 {
			return positional
		}
		positional = append(positional, fs.Arg(0))
		args = fs.Args()[1:]
	}
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", ":8443", "listen address")
	public := fs.String("public", "", "public host:port advertised to users (for the TLS cert)")
	useHTTP := fs.Bool("http", false, "serve plaintext HTTP (trusted LANs only)")
	data := dataFlag(fs)
	parseArgs(fs, args)

	store, err := openStore(*data)
	if err != nil {
		return err
	}
	srv := &Server{store: store}
	return srv.listenAndServe(*addr, *public, *useHTTP)
}

func cmdUserAdd(args []string) error {
	fs := flag.NewFlagSet("useradd", flag.ExitOnError)
	data := dataFlag(fs)
	name := first(parseArgs(fs, args))
	if name == "" {
		return errors.New("usage: dfs useradd <name>")
	}
	pass, err := readPassword()
	if err != nil {
		return err
	}
	if len(pass) < 8 {
		return errors.New("password must be at least 8 characters")
	}
	hash, err := hashPassword(pass)
	if err != nil {
		return err
	}
	store, err := openStore(*data)
	if err != nil {
		return err
	}
	if err := store.AddUser(name, hash); err != nil {
		if errors.Is(err, errExists) {
			return fmt.Errorf("user %q already exists", name)
		}
		return err
	}
	fmt.Printf("created user %q\n", name)
	return nil
}

func cmdUserDel(args []string) error {
	fs := flag.NewFlagSet("userdel", flag.ExitOnError)
	data := dataFlag(fs)
	name := first(parseArgs(fs, args))
	if name == "" {
		return errors.New("usage: dfs userdel <name>")
	}
	store, err := openStore(*data)
	if err != nil {
		return err
	}
	if err := store.RemoveUser(name); err != nil {
		return err
	}
	fmt.Printf("deleted user %q and its files\n", name)
	return nil
}

func cmdUsers(args []string) error {
	fs := flag.NewFlagSet("users", flag.ExitOnError)
	data := dataFlag(fs)
	parseArgs(fs, args)
	store, err := openStore(*data)
	if err != nil {
		return err
	}
	users, err := store.ListUsers()
	if err != nil {
		return err
	}
	if len(users) == 0 {
		fmt.Println("(no users)")
		return nil
	}
	for _, u := range users {
		fmt.Printf("%s\tcreated %s\n", u.Name, u.CreatedAt.Format("2006-01-02 15:04"))
	}
	return nil
}

func cmdPut(args []string) error {
	fs := flag.NewFlagSet("put", flag.ExitOnError)
	user := fs.String("user", "", "owner account (required)")
	data := dataFlag(fs)
	path := first(parseArgs(fs, args))
	if path == "" || *user == "" {
		return errors.New("usage: dfs put <file> --user <name>")
	}
	store, err := openStore(*data)
	if err != nil {
		return err
	}
	users, err := store.ListUsers()
	if err != nil {
		return err
	}
	if !hasUser(users, *user) {
		return fmt.Errorf("no such user %q", *user)
	}

	in, err := os.Open(path)
	if err != nil {
		return err
	}
	defer in.Close()
	fi, err := in.Stat()
	if err != nil {
		return err
	}
	id, err := randToken(16)
	if err != nil {
		return err
	}
	out, err := os.OpenFile(store.blobPath(id), os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if err := Encrypt(out, in, fi.Size(), store.master); err != nil {
		out.Close()
		os.Remove(store.blobPath(id))
		return err
	}
	out.Close()

	name := filepath.Base(path)
	ct := mime.TypeByExtension(filepath.Ext(name))
	if ct == "" {
		ct = "application/octet-stream"
	}
	f := &File{ID: id, Owner: *user, Name: name, ContentType: ct, Size: fi.Size(), CreatedAt: time.Now()}
	if err := store.AddFile(f); err != nil {
		os.Remove(store.blobPath(id))
		return err
	}
	fmt.Printf("stored %s as id %s for %s\n", name, id, *user)
	return nil
}

func cmdGet(args []string) error {
	fs := flag.NewFlagSet("get", flag.ExitOnError)
	out := fs.String("o", "", "output file (default: original name; '-' for stdout)")
	data := dataFlag(fs)
	id := first(parseArgs(fs, args))
	if id == "" {
		return errors.New("usage: dfs get <id> [-o out]")
	}
	store, err := openStore(*data)
	if err != nil {
		return err
	}
	f, err := store.GetFile(id)
	if err != nil {
		return err
	}
	blob, err := os.Open(store.blobPath(id))
	if err != nil {
		return err
	}
	defer blob.Close()

	var w io.Writer
	dest := *out
	switch {
	case dest == "-":
		w = os.Stdout
	default:
		if dest == "" {
			dest = f.Name
		}
		fh, err := os.Create(dest)
		if err != nil {
			return err
		}
		defer fh.Close()
		w = fh
	}
	if err := Decrypt(w, blob, store.master); err != nil {
		return err
	}
	if dest != "-" {
		fmt.Printf("wrote %s (%d bytes)\n", dest, f.Size)
	}
	return nil
}

func cmdLs(args []string) error {
	fs := flag.NewFlagSet("ls", flag.ExitOnError)
	user := fs.String("user", "", "limit to one user")
	data := dataFlag(fs)
	parseArgs(fs, args)
	store, err := openStore(*data)
	if err != nil {
		return err
	}
	files, err := store.ListFiles(*user)
	if err != nil {
		return err
	}
	if len(files) == 0 {
		fmt.Println("(no files)")
		return nil
	}
	for _, f := range files {
		share := ""
		if f.Share != "" {
			share = "\tshared:/s/" + f.Share
		}
		fmt.Printf("%s\t%s\t%s\t%d bytes%s\n", f.ID, f.Owner, f.Name, f.Size, share)
	}
	return nil
}

func cmdRm(args []string) error {
	fs := flag.NewFlagSet("rm", flag.ExitOnError)
	data := dataFlag(fs)
	id := first(parseArgs(fs, args))
	if id == "" {
		return errors.New("usage: dfs rm <id>")
	}
	store, err := openStore(*data)
	if err != nil {
		return err
	}
	if err := store.RemoveFile(id, ""); err != nil { // "" owner = admin force-delete
		return err
	}
	fmt.Printf("removed %s\n", id)
	return nil
}

// readPassword reads a password from $DFS_PASSWORD, or the first line of stdin.
// Stdlib has no terminal echo control, so when reading from stdin the input is
// visible — prefer piping or the env var in scripts.
func readPassword() (string, error) {
	if p := os.Getenv("DFS_PASSWORD"); p != "" {
		return p, nil
	}
	fmt.Fprint(os.Stderr, "password: ")
	b, err := io.ReadAll(io.LimitReader(os.Stdin, 4096))
	if err != nil {
		return "", err
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}

// first returns the first element of a slice, or "" if empty.
func first(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

func hasUser(users []User, name string) bool {
	for _, u := range users {
		if u.Name == name {
			return true
		}
	}
	return false
}
