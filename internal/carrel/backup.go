package carrel

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

// nodeFiles are the files under /etc/carrel on each node that a backup keeps:
// none holds a secret, and none can be rebuilt from the database.
var nodeFiles = []string{"node.json", "templates.json", "site.json"}

func (p *Platform) Backup(ctx context.Context, configDir string) (result D, err error) {
	defer func() {
		if value := recover(); value != nil {
			err = errors.New("control backup failed")
		}
	}()
	folder, e := os.MkdirTemp(filepath.Dir(p.Config.Database), "backup-")
	if e != nil {
		return nil, e
	}
	defer os.RemoveAll(folder)
	database := filepath.Join(folder, "carrel.db")
	p.Store.Exec("VACUUM INTO ?", database)
	check, e := OpenStore(database)
	if e != nil {
		return nil, e
	}
	integrity := check.Rows("PRAGMA integrity_check")
	check.DB.Close()
	if len(integrity) != 1 || integrity[0]["integrity_check"] != "ok" {
		return nil, errors.New("backup database integrity failure")
	}
	var buffer bytes.Buffer
	gz := gzip.NewWriter(&buffer)
	archive := tar.NewWriter(gz)
	add := func(source, name string) error {
		return filepath.WalkDir(source, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			info, err := entry.Info()
			if err != nil {
				return err
			}
			link := ""
			if info.Mode()&os.ModeSymlink != 0 {
				link, err = os.Readlink(path)
				if err != nil {
					return err
				}
			}
			header, err := tar.FileInfoHeader(info, link)
			if err != nil {
				return err
			}
			rel, err := filepath.Rel(source, path)
			if err != nil {
				return err
			}
			header.Name = filepath.ToSlash(name)
			if rel != "." {
				header.Name += "/" + filepath.ToSlash(rel)
			}
			if err = archive.WriteHeader(header); err != nil {
				return err
			}
			if info.Mode().IsRegular() {
				f, err := os.Open(path)
				if err != nil {
					return err
				}
				_, err = io.Copy(archive, f)
				f.Close()
				return err
			}
			return nil
		})
	}
	if e = add(database, "carrel.db"); e != nil {
		return nil, e
	}
	for _, name := range []string{"config.json", "node_key", "node_key.pub", "service_key", "service_key.pub", "ssh_config", "known_hosts"} {
		path := filepath.Join(configDir, name)
		// The keys come and go with configure-nodes.py: the service key before
		// its first run, the node key after the last node uses the agent
		// (#606). Any other missing file fails the backup.
		if _, err := os.Lstat(path); strings.Contains(name, "_key") && errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if e = add(path, "etc/carrel/"+name); e != nil {
			return nil, e
		}
	}
	// Files a restore cannot make again (#571): the private site CA (a new
	// one refuses every paired node) and the telemetry token the operator
	// was given, and the portal keys token. Each goes under files/<absolute path>, read through a link,
	// as a small regular file; another kind is left out with a warning so
	// the rest of the backup still lands.
	// The database CA too (#644): a new one breaks every database's
	// client certificates until each guest asks again.
	for _, path := range []string{p.Config.PrivateSiteCACertFile, p.Config.PrivateSiteCAKeyFile, p.Config.DatabaseCACertFile, p.Config.DatabaseCAKeyFile, p.Config.TelemetryTokenFile, p.Config.PortalKeysTokenFile} {
		if path == "" {
			continue
		}
		absolute, err := filepath.Abs(path)
		if err != nil {
			return nil, err
		}
		info, data, err := readSmallFile(absolute, 64<<10)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if errors.Is(err, errNotSmallFile) {
			slog.Warn("backup_file_skipped", "path", absolute, "reason", "not a regular file of at most 64 KiB")
			continue
		}
		if err != nil {
			return nil, err
		}
		header := &tar.Header{Name: "files" + filepath.ToSlash(absolute), Mode: int64(info.Mode().Perm()), Size: int64(len(data)),
			ModTime: info.ModTime(), Typeflag: tar.TypeReg, Uname: "carrel", Gname: "carrel"}
		if e = archive.WriteHeader(header); e != nil {
			return nil, e
		}
		if _, e = archive.Write(data); e != nil {
			return nil, e
		}
	}
	certificates := p.execution(ctx).CertificateDir()
	if _, e = os.Stat(certificates); e == nil {
		if e = add(certificates, "certificates"); e != nil {
			return nil, e
		}
	} else if !os.IsNotExist(e) {
		return nil, e
	}
	// Zone tokens are secrets like the private keys above (zones.go).
	zones := p.execution(ctx).zoneDir()
	if _, e = os.Stat(zones); e == nil {
		if e = add(zones, "zones"); e != nil {
			return nil, e
		}
	}
	// Source secrets too (sources.go).
	sources := p.execution(ctx).sourceDir()
	if _, e = os.Stat(sources); e == nil {
		if e = add(sources, "sources"); e != nil {
			return nil, e
		}
	}
	// Node files a reconcile cannot derive (PLAN 15.15 gap 8). A node that
	// does not answer is reported; the backup of everything else still lands.
	// Lab nodes only: a private site's reply is untrusted and its owner keeps
	// its own data (#1121).
	missing := []any{}
	for _, n := range p.Nodes() {
		// A hung node costs at most a minute of the nightly backup.
		nodeCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
		reply, err := p.Backend.Call(nodeCtx, D{"op": "node_files"}, n.Target)
		cancel()
		name := str(obj(reply)["node"])
		// The reply must come from the node it was asked, so two nodes never
		// share a directory.
		if err != nil || !nodeName.MatchString(name) || name != n.Name {
			missing = append(missing, n.Target)
			continue
		}
		// Real node files are a few KiB; a node over its budget is reported
		// instead of pushing the whole archive past the 10 MB limit of the
		// backup target.
		files, total := obj(obj(reply)["files"]), 0
		for _, content := range files {
			total += len(str(content))
		}
		if total > 256<<10 {
			missing = append(missing, n.Target)
			continue
		}
		for file, content := range files {
			data := []byte(str(content))
			if !contains(nodeFiles, file) {
				continue
			}
			header := &tar.Header{Name: "nodes/" + name + "/" + file, Mode: 0600, Size: int64(len(data)), ModTime: time.Now(), Typeflag: tar.TypeReg}
			if e = archive.WriteHeader(header); e != nil {
				return nil, e
			}
			if _, e = archive.Write(data); e != nil {
				return nil, e
			}
		}
	}
	if e = archive.Close(); e != nil {
		return nil, e
	}
	if e = gz.Close(); e != nil {
		return nil, e
	}
	if buffer.Len() > 10_000_000 {
		return nil, errors.New("backup exceeds bounded transfer size")
	}
	// The archive leaves the cluster: carrel-backup is a forced command on a
	// host outside it (scripts/backup-target.py).
	request := D{"op": "backup", "archive": base64.StdEncoding.EncodeToString(buffer.Bytes())}
	if len(missing) > 0 {
		// The target keeps a complete archive of the day over this one (#627).
		request["missing_nodes"] = missing
	}
	response, e := p.Backend.Call(ctx, request, "carrel-backup")
	if e != nil {
		return nil, e
	}
	if len(missing) > 0 {
		return merge(obj(response), D{"missing_nodes": missing}), nil
	}
	// A complete archive landed: carrel.backup.age counts from here (#1233).
	p.Store.SitePut(backupKind, backupLastID, D{"at": now()})
	return obj(response), nil
}

// The site row that holds when the last complete archive landed.
const backupKind, backupLastID = "backup", "last"

// reportBackupAge hands telemetry the seconds since the last complete
// archive landed, or since since when none has (#1233): an alert above
// 26 hours hears of a nightly backup that fails or never runs.
func (p *Platform) reportBackupAge(since time.Time) {
	from := float64(since.Unix())
	if at := num(p.Store.SiteGet(backupKind, backupLastID)["at"]); at > 0 {
		from = at
	}
	p.Telemetry.Gauge("carrel.backup.age", "s", max(now()-from, 0))
}

var errNotSmallFile = errors.New("not a regular file within the limit")

// readSmallFile reads a regular file of at most limit bytes through one open
// file, so the file checked is the file read (#1236). O_NONBLOCK keeps a FIFO
// put at the path from blocking the open.
func readSmallFile(path string, limit int64) (fs.FileInfo, []byte, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		// A socket or another kind that cannot be opened is skipped like
		// any other file that is not regular.
		if info, statErr := os.Stat(path); statErr == nil && !info.Mode().IsRegular() {
			return nil, nil, errNotSmallFile
		}
		return nil, nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, nil, err
	}
	if !info.Mode().IsRegular() || info.Size() > limit {
		return nil, nil, errNotSmallFile
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil {
		return nil, nil, err
	}
	// The file grew after the check.
	if int64(len(data)) > limit {
		return nil, nil, errNotSmallFile
	}
	return info, data, nil
}
