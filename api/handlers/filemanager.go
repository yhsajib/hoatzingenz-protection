package handlers

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"hoatzingenz-protection/api/models"
)

const (
	maxEditableSize = 5 << 20   // 5 MB
	maxUploadSize   = 256 << 20 // 256 MB
	maxExtractTotal = 512 << 20 // 512 MB zip-bomb guard
	maxSearchHits   = 200
)

var domainRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9.\-]*[a-zA-Z0-9])?$`)

// webRootBase returns the directory under which each site lives (<base>/<domain>).
func webRootBase() string {
	if v := os.Getenv("HZ_WEB_ROOT"); v != "" {
		return v
	}
	return "/var/www/html"
}

func siteRoot(domain string) (string, error) {
	if domain == "" || strings.Contains(domain, "..") || !domainRe.MatchString(domain) {
		return "", fmt.Errorf("invalid domain")
	}
	root := filepath.Join(webRootBase(), domain)
	if _, err := os.Stat(root); os.IsNotExist(err) {
		localFallback := filepath.Join("./data/sites", domain)
		if _, err := os.Stat(localFallback); err == nil {
			return localFallback, nil
		}
		_ = os.MkdirAll(root, 0755)
	}
	return root, nil
}

// resolvePath maps a user supplied path (absolute panel path or relative) to a real
// path guaranteed to be inside the site root (symlink escapes are rejected).
func resolvePath(root, userPath string) (string, error) {
	p := filepath.ToSlash(userPath)
	rootSlash := filepath.ToSlash(root)
	p = strings.TrimPrefix(p, rootSlash)
	p = strings.TrimPrefix(p, "/var/www/html/"+filepath.Base(root))
	full := filepath.Join(root, filepath.FromSlash(filepath.Clean("/"+p)))

	rootReal, err := filepath.EvalSymlinks(root)
	if err != nil {
		return "", err
	}
	// Evaluate the deepest existing ancestor to detect symlink escapes.
	check := full
	for {
		if _, err := os.Lstat(check); err == nil {
			break
		}
		parent := filepath.Dir(check)
		if parent == check {
			break
		}
		check = parent
	}
	real, err := filepath.EvalSymlinks(check)
	if err != nil {
		return "", err
	}
	if real != rootReal && !strings.HasPrefix(real, rootReal+string(os.PathSeparator)) {
		return "", fmt.Errorf("path escapes site root")
	}
	return full, nil
}

func toItem(root, full string, info os.FileInfo) models.FileItem {
	ext := "folder"
	if !info.IsDir() {
		ext = strings.TrimPrefix(strings.ToLower(filepath.Ext(info.Name())), ".")
		if ext == "" {
			ext = strings.TrimPrefix(info.Name(), ".")
		}
	}
	return models.FileItem{
		Name:        info.Name(),
		Path:        filepath.ToSlash(full),
		IsDir:       info.IsDir(),
		Size:        info.Size(),
		Permissions: fmt.Sprintf("%04o", info.Mode().Perm()),
		Extension:   ext,
		UpdatedAt:   info.ModTime(),
	}
}

func fmError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// HandleWebsiteFiles is a full-featured real file manager rooted at <web root>/<domain>.
//
//	GET    ?domain&path                list directory / read file
//	GET    ?domain&path&download=1     download file
//	GET    ?domain&path&preview=1      inline file preview (images, media, etc.)
//	GET    ?domain&path&search=<q>     recursive filename search under path
//	GET    ?domain&path&info=1         detailed properties for file or folder
//	POST   json {domain,path,content}  save file
//	POST   json {domain,path,action: mkdir|create|rename|delete|bulk_delete|chmod|copy|move|compress|extract|install_wordpress, ...}
//	POST   multipart (domain, path=<dir>, files[], relative_paths[]) upload files/folders
//	DELETE ?domain&path
func (h *APIHandler) HandleWebsiteFiles(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	domain := q.Get("domain")
	var jsonReq struct {
		Domain      string   `json:"domain"`
		Path        string   `json:"path"`
		Paths       []string `json:"paths"`
		Destination string   `json:"destination"`
		ArchiveName string   `json:"archive_name"`
		Format      string   `json:"format"`
		Content     string   `json:"content"`
		Action      string   `json:"action"`
		NewName     string   `json:"new_name"`
		Permissions string   `json:"permissions"`
		Recursive   bool     `json:"recursive"`
	}
	isMultipart := strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data")

	if r.Method == http.MethodPost {
		if isMultipart {
			r.Body = http.MaxBytesReader(w, r.Body, maxUploadSize)
			if err := r.ParseMultipartForm(32 << 20); err != nil {
				fmError(w, http.StatusBadRequest, "Invalid upload: "+err.Error())
				return
			}
			domain = r.FormValue("domain")
			jsonReq.Path = r.FormValue("path")
		} else {
			if err := json.NewDecoder(r.Body).Decode(&jsonReq); err != nil {
				fmError(w, http.StatusBadRequest, "Invalid request")
				return
			}
			domain = jsonReq.Domain
		}
	}

	root, err := siteRoot(domain)
	if err != nil {
		fmError(w, http.StatusBadRequest, err.Error())
		return
	}

	userPath := q.Get("path")
	if r.Method == http.MethodPost {
		userPath = jsonReq.Path
	}

	// Allow initial listing of a non-provisioned site by creating its directory on demand.
	if r.Method == http.MethodGet && userPath == "" {
		if _, statErr := os.Stat(root); os.IsNotExist(statErr) {
			if mkErr := os.MkdirAll(root, 0755); mkErr != nil {
				fmError(w, http.StatusNotFound, "Site directory does not exist and could not be created: "+mkErr.Error())
				return
			}
		}
	}
	if _, statErr := os.Stat(root); statErr != nil {
		fmError(w, http.StatusNotFound, "Site directory not found: "+root)
		return
	}

	full, err := resolvePath(root, userPath)
	if err != nil {
		fmError(w, http.StatusForbidden, "Access denied: "+err.Error())
		return
	}

	switch r.Method {
	case http.MethodGet:
		info, err := os.Stat(full)
		if err != nil {
			fmError(w, http.StatusNotFound, "Not found")
			return
		}

		// Detailed file/folder properties
		if q.Get("info") == "1" {
			item := toItem(root, full, info)
			resp := map[string]interface{}{
				"item":          item,
				"mode_string":   info.Mode().String(),
				"mime_type":     detectMimeType(full, info),
				"relative_path": relativeDisplayPath(root, full),
			}
			if info.IsDir() {
				var totalSize int64
				var fileCount, dirCount int
				_ = filepath.Walk(full, func(p string, fi os.FileInfo, walkErr error) error {
					if walkErr != nil || p == full {
						return nil
					}
					if fileCount+dirCount >= 50000 {
						return filepath.SkipAll
					}
					if fi.IsDir() {
						dirCount++
					} else {
						fileCount++
						totalSize += fi.Size()
					}
					return nil
				})
				resp["total_size"] = totalSize
				resp["file_count"] = fileCount
				resp["dir_count"] = dirCount
			}
			writeJSON(w, http.StatusOK, resp)
			return
		}

		// Recursive filename search
		if searchQ := strings.TrimSpace(q.Get("search")); searchQ != "" {
			if !info.IsDir() {
				full = filepath.Dir(full)
			}
			needle := strings.ToLower(searchQ)
			matches := make([]models.FileItem, 0, 32)
			truncated := false
			_ = filepath.Walk(full, func(p string, fi os.FileInfo, walkErr error) error {
				if walkErr != nil || p == full {
					return nil
				}
				if fi.IsDir() && (fi.Name() == ".git" || fi.Name() == "node_modules") {
					return filepath.SkipDir
				}
				if strings.Contains(strings.ToLower(fi.Name()), needle) {
					matches = append(matches, toItem(root, p, fi))
					if len(matches) >= maxSearchHits {
						truncated = true
						return filepath.SkipAll
					}
				}
				return nil
			})
			sort.Slice(matches, func(i, j int) bool {
				if matches[i].IsDir != matches[j].IsDir {
					return matches[i].IsDir
				}
				return strings.ToLower(matches[i].Path) < strings.ToLower(matches[j].Path)
			})
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"data":      matches,
				"path":      filepath.ToSlash(full),
				"root":      filepath.ToSlash(root),
				"search":    searchQ,
				"truncated": truncated,
			})
			return
		}

		if info.IsDir() {
			entries, err := os.ReadDir(full)
			if err != nil {
				fmError(w, http.StatusInternalServerError, err.Error())
				return
			}
			items := make([]models.FileItem, 0, len(entries))
			for _, e := range entries {
				fi, err := e.Info()
				if err != nil {
					continue
				}
				if fi.Mode()&os.ModeSymlink != 0 {
					if st, err := os.Stat(filepath.Join(full, e.Name())); err == nil {
						fi = st
					}
				}
				items = append(items, toItem(root, filepath.Join(full, e.Name()), fi))
			}
			sort.Slice(items, func(i, j int) bool {
				if items[i].IsDir != items[j].IsDir {
					return items[i].IsDir
				}
				return strings.ToLower(items[i].Name) < strings.ToLower(items[j].Name)
			})
			isWP := false
			if _, err := os.Stat(filepath.Join(root, "wp-includes")); err == nil {
				isWP = true
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"data":      items,
				"path":      filepath.ToSlash(full),
				"root":      filepath.ToSlash(root),
				"wordpress": isWP,
				"is_root":   full == root,
				"parent":    parentPath(root, full),
			})
			return
		}
		if q.Get("download") == "1" {
			w.Header().Set("Content-Disposition", "attachment; filename=\""+info.Name()+"\"")
			http.ServeFile(w, r, full)
			return
		}
		if q.Get("preview") == "1" {
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Content-Security-Policy", "sandbox; default-src 'none'; img-src 'self' data:; style-src 'unsafe-inline';")
			if ct := mime.TypeByExtension(filepath.Ext(full)); ct != "" {
				w.Header().Set("Content-Type", ct)
			}
			http.ServeFile(w, r, full)
			return
		}
		if info.Size() > maxEditableSize {
			fmError(w, http.StatusRequestEntityTooLarge, "File too large to edit in browser (use download)")
			return
		}
		data, err := os.ReadFile(full)
		if err != nil {
			fmError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]interface{}{
			"path":        filepath.ToSlash(full),
			"content":     string(data),
			"size":        info.Size(),
			"permissions": fmt.Sprintf("%04o", info.Mode().Perm()),
			"updated_at":  info.ModTime(),
		})

	case http.MethodPost:
		if isMultipart {
			dir := full
			if err := os.MkdirAll(dir, 0755); err != nil {
				fmError(w, http.StatusInternalServerError, err.Error())
				return
			}
			relPaths := r.MultipartForm.Value["relative_paths"]
			count := 0
			fileIdx := 0
			for _, fhs := range r.MultipartForm.File {
				for _, fh := range fhs {
					rel := ""
					if fileIdx < len(relPaths) {
						rel = strings.TrimSpace(relPaths[fileIdx])
					}
					fileIdx++

					var target string
					if rel != "" && !strings.Contains(rel, "..") {
						cleanRel := filepath.FromSlash(strings.TrimPrefix(filepath.Clean("/"+filepath.ToSlash(rel)), "/"))
						candidate := filepath.Join(dir, cleanRel)
						resolved, rErr := resolvePath(root, candidate)
						if rErr != nil {
							continue
						}
						target = resolved
					} else {
						name := filepath.Base(fh.Filename)
						if name == "." || name == "/" || name == "" {
							continue
						}
						target = filepath.Join(dir, name)
					}

					if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
						fmError(w, http.StatusInternalServerError, err.Error())
						return
					}
					src, err := fh.Open()
					if err != nil {
						continue
					}
					dst, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
					if err != nil {
						src.Close()
						fmError(w, http.StatusInternalServerError, err.Error())
						return
					}
					_, cpErr := io.Copy(dst, src)
					dst.Close()
					src.Close()
					if cpErr != nil {
						fmError(w, http.StatusInternalServerError, cpErr.Error())
						return
					}
					count++
				}
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{"message": fmt.Sprintf("Uploaded %d file(s)", count)})
			return
		}

		switch jsonReq.Action {
		case "", "save":
			if userPath == "" {
				fmError(w, http.StatusBadRequest, "path required")
				return
			}
			if fi, err := os.Stat(full); err == nil && fi.IsDir() {
				fmError(w, http.StatusBadRequest, "Path is a directory")
				return
			}
			mode := os.FileMode(0644)
			if fi, err := os.Stat(full); err == nil {
				mode = fi.Mode().Perm()
			}
			if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
				fmError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if err := os.WriteFile(full, []byte(jsonReq.Content), mode); err != nil {
				fmError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"message": "File saved successfully"})

		case "create":
			if _, err := os.Stat(full); err == nil {
				fmError(w, http.StatusConflict, "Already exists")
				return
			}
			if err := os.MkdirAll(filepath.Dir(full), 0755); err != nil {
				fmError(w, http.StatusInternalServerError, err.Error())
				return
			}
			if err := os.WriteFile(full, []byte(jsonReq.Content), 0644); err != nil {
				fmError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusCreated, map[string]string{"message": "File created"})

		case "mkdir":
			if err := os.MkdirAll(full, 0755); err != nil {
				fmError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusCreated, map[string]string{"message": "Folder created"})

		case "rename":
			if jsonReq.NewName == "" || strings.ContainsAny(jsonReq.NewName, `/\`) || jsonReq.NewName == ".." {
				fmError(w, http.StatusBadRequest, "Invalid new name")
				return
			}
			if full == root {
				fmError(w, http.StatusForbidden, "Cannot rename site root")
				return
			}
			dest := filepath.Join(filepath.Dir(full), jsonReq.NewName)
			if _, err := os.Stat(dest); err == nil {
				fmError(w, http.StatusConflict, "Target already exists")
				return
			}
			if err := os.Rename(full, dest); err != nil {
				fmError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"message": "Renamed to " + jsonReq.NewName})

		case "delete":
			if full == root {
				fmError(w, http.StatusForbidden, "Cannot delete site root")
				return
			}
			if err := os.RemoveAll(full); err != nil {
				fmError(w, http.StatusInternalServerError, err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"message": "Deleted"})

		case "bulk_delete":
			if len(jsonReq.Paths) == 0 {
				fmError(w, http.StatusBadRequest, "No paths specified")
				return
			}
			deleted := 0
			for _, p := range jsonReq.Paths {
				target, rErr := resolvePath(root, p)
				if rErr != nil || target == root {
					continue
				}
				if err := os.RemoveAll(target); err == nil {
					deleted++
				}
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"message": fmt.Sprintf("Deleted %d item(s)", deleted),
				"deleted": deleted,
			})

		case "chmod":
			m, err := strconv.ParseUint(jsonReq.Permissions, 8, 32)
			if err != nil || m > 0777 {
				fmError(w, http.StatusBadRequest, "Invalid permissions (use octal e.g. 0755)")
				return
			}
			targets := jsonReq.Paths
			if len(targets) == 0 {
				targets = []string{userPath}
			}
			updated := 0
			for _, t := range targets {
				resolved, rErr := resolvePath(root, t)
				if rErr != nil {
					continue
				}
				if jsonReq.Recursive {
					_ = filepath.Walk(resolved, func(p string, fi os.FileInfo, walkErr error) error {
						if walkErr != nil {
							return nil
						}
						if fi.Mode()&os.ModeSymlink != 0 {
							return nil
						}
						if err := os.Chmod(p, os.FileMode(m)); err == nil {
							updated++
						}
						return nil
					})
				} else {
					if err := os.Chmod(resolved, os.FileMode(m)); err != nil {
						fmError(w, http.StatusInternalServerError, err.Error())
						return
					}
					updated++
				}
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"message": fmt.Sprintf("Updated permissions to %04o (%d item(s))", m, updated),
			})

		case "copy":
			sources := jsonReq.Paths
			if len(sources) == 0 && userPath != "" {
				sources = []string{userPath}
			}
			if len(sources) == 0 {
				fmError(w, http.StatusBadRequest, "No source paths specified")
				return
			}
			destDir, err := resolvePath(root, jsonReq.Destination)
			if err != nil {
				fmError(w, http.StatusForbidden, "Invalid destination: "+err.Error())
				return
			}
			if err := os.MkdirAll(destDir, 0755); err != nil {
				fmError(w, http.StatusInternalServerError, err.Error())
				return
			}
			copied := 0
			for _, s := range sources {
				src, rErr := resolvePath(root, s)
				if rErr != nil || src == root {
					continue
				}
				target := uniqueTargetPath(destDir, filepath.Base(src))
				if target == src || strings.HasPrefix(target, src+string(os.PathSeparator)) {
					fmError(w, http.StatusBadRequest, "Cannot copy a folder into itself")
					return
				}
				if err := copyRecursive(src, target); err != nil {
					fmError(w, http.StatusInternalServerError, "Copy failed: "+err.Error())
					return
				}
				copied++
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"message": fmt.Sprintf("Copied %d item(s)", copied),
			})

		case "move":
			sources := jsonReq.Paths
			if len(sources) == 0 && userPath != "" {
				sources = []string{userPath}
			}
			if len(sources) == 0 {
				fmError(w, http.StatusBadRequest, "No source paths specified")
				return
			}
			destDir, err := resolvePath(root, jsonReq.Destination)
			if err != nil {
				fmError(w, http.StatusForbidden, "Invalid destination: "+err.Error())
				return
			}
			if err := os.MkdirAll(destDir, 0755); err != nil {
				fmError(w, http.StatusInternalServerError, err.Error())
				return
			}
			moved := 0
			for _, s := range sources {
				src, rErr := resolvePath(root, s)
				if rErr != nil || src == root {
					continue
				}
				target := filepath.Join(destDir, filepath.Base(src))
				if target == src {
					continue
				}
				if strings.HasPrefix(destDir, src+string(os.PathSeparator)) || destDir == src {
					fmError(w, http.StatusBadRequest, "Cannot move a folder into itself")
					return
				}
				if _, err := os.Stat(target); err == nil {
					target = uniqueTargetPath(destDir, filepath.Base(src))
				}
				if err := os.Rename(src, target); err != nil {
					// Cross-device fallback: copy then remove
					if err := copyRecursive(src, target); err != nil {
						fmError(w, http.StatusInternalServerError, "Move failed: "+err.Error())
						return
					}
					_ = os.RemoveAll(src)
				}
				moved++
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"message": fmt.Sprintf("Moved %d item(s)", moved),
			})

		case "compress":
			sources := jsonReq.Paths
			if len(sources) == 0 && userPath != "" {
				sources = []string{userPath}
			}
			if len(sources) == 0 {
				fmError(w, http.StatusBadRequest, "No files selected to compress")
				return
			}
			format := strings.ToLower(strings.TrimSpace(jsonReq.Format))
			if format != "tar.gz" && format != "tgz" {
				format = "zip"
			}
			baseDir := full
			if fi, err := os.Stat(baseDir); err != nil || !fi.IsDir() {
				baseDir = filepath.Dir(baseDir)
			}
			archiveName := strings.TrimSpace(jsonReq.ArchiveName)
			if archiveName == "" {
				archiveName = fmt.Sprintf("archive-%s", time.Now().Format("20060102-150405"))
			}
			archiveName = filepath.Base(archiveName)
			if strings.ContainsAny(archiveName, `/\`) || archiveName == "." || archiveName == ".." {
				fmError(w, http.StatusBadRequest, "Invalid archive name")
				return
			}
			if format == "zip" && !strings.HasSuffix(strings.ToLower(archiveName), ".zip") {
				archiveName += ".zip"
			}
			if (format == "tar.gz" || format == "tgz") && !strings.HasSuffix(strings.ToLower(archiveName), ".tar.gz") && !strings.HasSuffix(strings.ToLower(archiveName), ".tgz") {
				archiveName += ".tar.gz"
			}
			archivePath, err := resolvePath(root, filepath.Join(baseDir, archiveName))
			if err != nil {
				fmError(w, http.StatusForbidden, "Invalid archive path")
				return
			}
			resolvedSources := make([]string, 0, len(sources))
			for _, s := range sources {
				rs, rErr := resolvePath(root, s)
				if rErr == nil {
					resolvedSources = append(resolvedSources, rs)
				}
			}
			if len(resolvedSources) == 0 {
				fmError(w, http.StatusBadRequest, "No valid files to compress")
				return
			}
			var compErr error
			if format == "zip" {
				compErr = createZipArchive(archivePath, resolvedSources)
			} else {
				compErr = createTarGzArchive(archivePath, resolvedSources)
			}
			if compErr != nil {
				fmError(w, http.StatusInternalServerError, "Compression failed: "+compErr.Error())
				return
			}
			writeJSON(w, http.StatusCreated, map[string]string{
				"message": "Created archive " + archiveName,
				"path":    filepath.ToSlash(archivePath),
			})

		case "extract":
			if full == root {
				fmError(w, http.StatusBadRequest, "Specify an archive file to extract")
				return
			}
			destDir := filepath.Dir(full)
			if strings.TrimSpace(jsonReq.Destination) != "" {
				d, dErr := resolvePath(root, jsonReq.Destination)
				if dErr != nil {
					fmError(w, http.StatusForbidden, "Invalid extraction destination")
					return
				}
				destDir = d
			}
			if err := os.MkdirAll(destDir, 0755); err != nil {
				fmError(w, http.StatusInternalServerError, err.Error())
				return
			}
			lower := strings.ToLower(full)
			var extErr error
			var count int
			switch {
			case strings.HasSuffix(lower, ".zip"):
				count, extErr = extractZipArchive(full, destDir)
			case strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz"):
				count, extErr = extractTarGzArchive(full, destDir, true)
			case strings.HasSuffix(lower, ".tar"):
				count, extErr = extractTarGzArchive(full, destDir, false)
			default:
				fmError(w, http.StatusBadRequest, "Unsupported archive format (supported: .zip, .tar.gz, .tgz, .tar)")
				return
			}
			if extErr != nil {
				fmError(w, http.StatusInternalServerError, "Extract failed: "+extErr.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]interface{}{
				"message": fmt.Sprintf("Extracted %d item(s) into %s", count, relativeDisplayPath(root, destDir)),
			})

		case "install_wordpress":
			if err := installWordPress(root); err != nil {
				fmError(w, http.StatusInternalServerError, "WordPress install failed: "+err.Error())
				return
			}
			writeJSON(w, http.StatusOK, map[string]string{"message": "WordPress core installed"})

		default:
			fmError(w, http.StatusBadRequest, "Unknown action")
		}

	case http.MethodDelete:
		if userPath == "" || full == root {
			fmError(w, http.StatusForbidden, "Cannot delete site root")
			return
		}
		if err := os.RemoveAll(full); err != nil {
			fmError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"message": "Deleted"})

	default:
		fmError(w, http.StatusMethodNotAllowed, "Method not allowed")
	}
}

func parentPath(root, full string) string {
	if full == root {
		return filepath.ToSlash(root)
	}
	return filepath.ToSlash(filepath.Dir(full))
}

func relativeDisplayPath(root, full string) string {
	rel, err := filepath.Rel(root, full)
	if err != nil || rel == "." {
		return "/"
	}
	return "/" + filepath.ToSlash(rel)
}

func detectMimeType(full string, info os.FileInfo) string {
	if info.IsDir() {
		return "inode/directory"
	}
	if ct := mime.TypeByExtension(filepath.Ext(full)); ct != "" {
		return ct
	}
	f, err := os.Open(full)
	if err != nil {
		return "application/octet-stream"
	}
	defer f.Close()
	buf := make([]byte, 512)
	n, _ := f.Read(buf)
	if n == 0 {
		return "text/plain"
	}
	return http.DetectContentType(buf[:n])
}

func uniqueTargetPath(destDir, baseName string) string {
	candidate := filepath.Join(destDir, baseName)
	if _, err := os.Stat(candidate); os.IsNotExist(err) {
		return candidate
	}
	ext := filepath.Ext(baseName)
	stem := strings.TrimSuffix(baseName, ext)
	// Handle .tar.gz cleanly
	if strings.HasSuffix(strings.ToLower(baseName), ".tar.gz") {
		ext = baseName[len(baseName)-7:]
		stem = baseName[:len(baseName)-7]
	}
	for i := 1; i < 1000; i++ {
		suffix := " (copy)"
		if i > 1 {
			suffix = fmt.Sprintf(" (copy %d)", i)
		}
		c := filepath.Join(destDir, stem+suffix+ext)
		if _, err := os.Stat(c); os.IsNotExist(err) {
			return c
		}
	}
	return filepath.Join(destDir, fmt.Sprintf("%s-%d%s", stem, time.Now().Unix(), ext))
}

func copyRecursive(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return nil
	}
	if info.IsDir() {
		if err := os.MkdirAll(dst, info.Mode().Perm()); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := copyRecursive(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
				return err
			}
		}
		return nil
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, info.Mode().Perm())
	if err != nil {
		return err
	}
	defer out.Close()
	_, err = io.Copy(out, in)
	return err
}

func createZipArchive(archivePath string, sources []string) error {
	out, err := os.Create(archivePath)
	if err != nil {
		return err
	}
	defer out.Close()
	zw := zip.NewWriter(out)
	defer zw.Close()

	for _, src := range sources {
		baseParent := filepath.Dir(src)
		err := filepath.Walk(src, func(p string, fi os.FileInfo, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if p == archivePath {
				return nil
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				return nil
			}
			rel, err := filepath.Rel(baseParent, p)
			if err != nil {
				return err
			}
			rel = filepath.ToSlash(rel)
			if fi.IsDir() {
				_, err := zw.Create(rel + "/")
				return err
			}
			hdr, err := zip.FileInfoHeader(fi)
			if err != nil {
				return err
			}
			hdr.Name = rel
			hdr.Method = zip.Deflate
			w, err := zw.CreateHeader(hdr)
			if err != nil {
				return err
			}
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer f.Close()
			_, err = io.Copy(w, f)
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func createTarGzArchive(archivePath string, sources []string) error {
	out, err := os.Create(archivePath)
	if err != nil {
		return err
	}
	defer out.Close()
	gw := gzip.NewWriter(out)
	defer gw.Close()
	tw := tar.NewWriter(gw)
	defer tw.Close()

	for _, src := range sources {
		baseParent := filepath.Dir(src)
		err := filepath.Walk(src, func(p string, fi os.FileInfo, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if p == archivePath {
				return nil
			}
			if fi.Mode()&os.ModeSymlink != 0 {
				return nil
			}
			rel, err := filepath.Rel(baseParent, p)
			if err != nil {
				return err
			}
			hdr, err := tar.FileInfoHeader(fi, "")
			if err != nil {
				return err
			}
			hdr.Name = filepath.ToSlash(rel)
			if err := tw.WriteHeader(hdr); err != nil {
				return err
			}
			if fi.IsDir() {
				return nil
			}
			f, err := os.Open(p)
			if err != nil {
				return err
			}
			defer f.Close()
			_, err = io.Copy(tw, f)
			return err
		})
		if err != nil {
			return err
		}
	}
	return nil
}

func extractZipArchive(archivePath, destDir string) (int, error) {
	zr, err := zip.OpenReader(archivePath)
	if err != nil {
		return 0, err
	}
	defer zr.Close()

	destClean := filepath.Clean(destDir)
	var totalBytes int64
	count := 0

	for _, f := range zr.File {
		target := filepath.Join(destClean, filepath.FromSlash(f.Name))
		if target != destClean && !strings.HasPrefix(target, destClean+string(os.PathSeparator)) {
			return count, fmt.Errorf("unsafe archive entry path: %s", f.Name)
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0755); err != nil {
				return count, err
			}
			count++
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return count, err
		}
		rc, err := f.Open()
		if err != nil {
			return count, err
		}
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, f.Mode()&0777|0600)
		if err != nil {
			rc.Close()
			return count, err
		}
		n, cpErr := io.Copy(out, io.LimitReader(rc, maxExtractTotal-totalBytes+1))
		out.Close()
		rc.Close()
		if cpErr != nil {
			return count, cpErr
		}
		totalBytes += n
		if totalBytes > maxExtractTotal {
			return count, fmt.Errorf("archive exceeds max allowed extracted size")
		}
		count++
	}
	return count, nil
}

func extractTarGzArchive(archivePath, destDir string, isGzip bool) (int, error) {
	f, err := os.Open(archivePath)
	if err != nil {
		return 0, err
	}
	defer f.Close()

	var r io.Reader = f
	if isGzip {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return 0, err
		}
		defer gz.Close()
		r = gz
	}

	tr := tar.NewReader(r)
	destClean := filepath.Clean(destDir)
	var totalBytes int64
	count := 0

	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return count, err
		}
		target := filepath.Join(destClean, filepath.FromSlash(hdr.Name))
		if target != destClean && !strings.HasPrefix(target, destClean+string(os.PathSeparator)) {
			return count, fmt.Errorf("unsafe archive entry path: %s", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0755); err != nil {
				return count, err
			}
			count++
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
				return count, err
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, os.FileMode(hdr.Mode)&0777|0600)
			if err != nil {
				return count, err
			}
			n, cpErr := io.Copy(out, io.LimitReader(tr, maxExtractTotal-totalBytes+1))
			out.Close()
			if cpErr != nil {
				return count, cpErr
			}
			totalBytes += n
			if totalBytes > maxExtractTotal {
				return count, fmt.Errorf("archive exceeds max allowed extracted size")
			}
			count++
		}
	}
	return count, nil
}

// installWordPress downloads the latest WordPress release and extracts it into root,
// without overwriting existing files (wp-config.php, wp-content customisations are kept).
func installWordPress(root string) error {
	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Get("https://wordpress.org/latest.tar.gz")
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("download returned %s", resp.Status)
	}
	gz, err := gzip.NewReader(resp.Body)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return err
		}
		name := strings.TrimPrefix(filepath.ToSlash(hdr.Name), "wordpress/")
		if name == "" || strings.HasPrefix(name, "wordpress") {
			continue
		}
		target := filepath.Join(root, filepath.FromSlash(name))
		if target != root && !strings.HasPrefix(target, root+string(os.PathSeparator)) {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
		case tar.TypeReg:
			if _, err := os.Stat(target); err == nil {
				continue
			}
			if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
				return err
			}
			f, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY, os.FileMode(hdr.Mode)&0777|0600)
			if err != nil {
				return err
			}
			if _, err := io.Copy(f, tr); err != nil {
				f.Close()
				return err
			}
			f.Close()
		}
	}
	return nil
}
