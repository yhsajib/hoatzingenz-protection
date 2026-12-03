import React, { useState, useEffect, useRef, useMemo, useCallback } from 'react';
import {
  Folder,
  FolderOpen,
  FolderPlus,
  File,
  FileCode,
  FileText,
  FileJson,
  FileArchive,
  FilePlus,
  Image as ImageIcon,
  Database,
  Lock,
  Upload,
  Download,
  Trash2,
  Edit3,
  Copy,
  Scissors,
  ClipboardPaste,
  Search,
  RefreshCw,
  ArrowUp,
  ArrowLeft,
  ArrowRight,
  Home,
  ChevronRight,
  LayoutGrid,
  List,
  Eye,
  EyeOff,
  Shield,
  Maximize2,
  Minimize2,
  Save,
  X,
  Check,
  Archive,
  PackageOpen,
  Info,
  MoreVertical,
  WrapText,
  AlertTriangle,
  HardDrive,
  ArrowUpDown,
  ChevronUp,
  ChevronDown,
  Sparkles,
  CopyCheck,
} from 'lucide-react';

export interface FileItem {
  name: string;
  path: string;
  is_dir: boolean;
  size: number;
  permissions: string;
  extension: string;
  updated_at?: string;
}

interface FileManagerTabProps {
  domain: string;
  documentRoot: string;
  siteType: string;
  apiBase: string;
  showToast: (msg: string) => void;
}

type SortField = 'name' | 'size' | 'permissions' | 'updated_at';
type SortDir = 'asc' | 'desc';

interface FilePropertiesData {
  item: FileItem;
  mode_string: string;
  mime_type: string;
  relative_path: string;
  total_size?: number;
  file_count?: number;
  dir_count?: number;
}

const IMAGE_EXTS = new Set(['png', 'jpg', 'jpeg', 'gif', 'webp', 'svg', 'ico', 'bmp', 'avif']);
const ARCHIVE_EXTS = new Set(['zip', 'gz', 'tgz', 'tar']);
const CODE_EXTS = new Set([
  'php', 'js', 'jsx', 'ts', 'tsx', 'html', 'htm', 'css', 'scss', 'less',
  'py', 'go', 'rb', 'sh', 'bash', 'yml', 'yaml', 'xml', 'ini', 'conf', 'htaccess', 'env',
]);
const BINARY_EXTS = new Set([
  'png', 'jpg', 'jpeg', 'gif', 'webp', 'ico', 'bmp', 'avif', 'pdf',
  'mp4', 'mp3', 'mov', 'avi', 'wav', 'woff', 'woff2', 'ttf', 'eot', 'otf',
  'zip', 'gz', 'tgz', 'tar', 'rar', '7z', 'exe', 'bin', 'so', 'dll',
]);

function isArchiveFile(name: string): boolean {
  const lower = name.toLowerCase();
  return lower.endsWith('.zip') || lower.endsWith('.tar.gz') || lower.endsWith('.tgz') || lower.endsWith('.tar');
}

function isImageFile(ext: string): boolean {
  return IMAGE_EXTS.has(ext.toLowerCase());
}

function isBinaryFile(name: string, ext: string): boolean {
  return isArchiveFile(name) || BINARY_EXTS.has(ext.toLowerCase());
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes < 0) return '--';
  if (bytes === 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const i = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  const val = bytes / Math.pow(1024, i);
  return `${i === 0 ? val : val.toFixed(val >= 100 ? 0 : val >= 10 ? 1 : 2)} ${units[i]}`;
}

function formatRelativeDate(dateStr?: string): { short: string; full: string } {
  if (!dateStr) return { short: '--', full: '' };
  const d = new Date(dateStr);
  if (Number.isNaN(d.getTime())) return { short: '--', full: dateStr };
  const diffSec = Math.floor((Date.now() - d.getTime()) / 1000);
  let short = d.toLocaleDateString();
  if (diffSec < 60) short = 'Just now';
  else if (diffSec < 3600) short = `${Math.floor(diffSec / 60)}m ago`;
  else if (diffSec < 86400) short = `${Math.floor(diffSec / 3600)}h ago`;
  else if (diffSec < 86400 * 7) short = `${Math.floor(diffSec / 86400)}d ago`;
  return { short, full: d.toLocaleString() };
}

function octalToSymbolic(octal: string): string {
  const num = parseInt(octal.replace(/^0+/, '') || '0', 8);
  if (Number.isNaN(num)) return '---------';
  const map = ['---', '--x', '-w-', '-wx', 'r--', 'r-x', 'rw-', 'rwx'];
  const o = (num >> 6) & 7;
  const g = (num >> 3) & 7;
  const p = num & 7;
  return `${map[o]}${map[g]}${map[p]}`;
}

function renderFileIcon(file: FileItem, sizeClass = 'w-4 h-4') {
  if (file.is_dir) {
    return <Folder className={`${sizeClass} text-amber-400 shrink-0`} />;
  }
  const ext = file.extension.toLowerCase();
  const lower = file.name.toLowerCase();
  if (lower === '.env' || lower === '.htaccess' || lower === 'wp-config.php') {
    return <Lock className={`${sizeClass} text-emerald-400 shrink-0`} />;
  }
  if (isImageFile(ext)) {
    return <ImageIcon className={`${sizeClass} text-pink-400 shrink-0`} />;
  }
  if (isArchiveFile(file.name) || ARCHIVE_EXTS.has(ext)) {
    return <FileArchive className={`${sizeClass} text-orange-400 shrink-0`} />;
  }
  if (ext === 'json') {
    return <FileJson className={`${sizeClass} text-yellow-400 shrink-0`} />;
  }
  if (ext === 'sql' || ext === 'db' || ext === 'sqlite') {
    return <Database className={`${sizeClass} text-indigo-400 shrink-0`} />;
  }
  if (CODE_EXTS.has(ext)) {
    return <FileCode className={`${sizeClass} text-cyan-400 shrink-0`} />;
  }
  if (ext === 'md' || ext === 'txt' || ext === 'log' || ext === 'csv') {
    return <FileText className={`${sizeClass} text-slate-300 shrink-0`} />;
  }
  return <File className={`${sizeClass} text-slate-400 shrink-0`} />;
}

const FILE_TEMPLATES: { label: string; name: string; content: string }[] = [
  { label: 'Blank File', name: 'untitled.txt', content: '' },
  {
    label: 'PHP Script',
    name: 'index.php',
    content: `<?php\n// Created via HoatzinGenz File Manager\ndeclare(strict_types=1);\n\necho "Hello from PHP " . PHP_VERSION;\n`,
  },
  {
    label: 'WordPress .htaccess',
    name: '.htaccess',
    content: `# BEGIN WordPress\n<IfModule mod_rewrite.c>\nRewriteEngine On\nRewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]\nRewriteBase /\nRewriteRule ^index\\.php$ - [L]\nRewriteCond %{REQUEST_FILENAME} !-f\nRewriteCond %{REQUEST_FILENAME} !-d\nRewriteRule . /index.php [L]\n</IfModule>\n# END WordPress\n`,
  },
  {
    label: 'robots.txt',
    name: 'robots.txt',
    content: `User-agent: *\nDisallow: /wp-admin/\nAllow: /wp-admin/admin-ajax.php\n`,
  },
];

export const FileManagerTab: React.FC<FileManagerTabProps> = ({
  domain,
  documentRoot,
  siteType,
  apiBase,
  showToast,
}) => {
  // Navigation & file state
  const [files, setFiles] = useState<FileItem[]>([]);
  const [currentPath, setCurrentPath] = useState<string>('');
  const [rootPath, setRootPath] = useState<string>('');
  const [isWordPress, setIsWordPress] = useState<boolean>(false);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);

  // Navigation history
  const [history, setHistory] = useState<string[]>([]);
  const [historyIdx, setHistoryIdx] = useState<number>(-1);

  // View, filter & sorting
  const [viewMode, setViewMode] = useState<'list' | 'grid'>('list');
  const [showHidden, setShowHidden] = useState<boolean>(true);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [deepSearchMode, setDeepSearchMode] = useState<boolean>(false);
  const [deepSearchResults, setDeepSearchResults] = useState<FileItem[] | null>(null);
  const [deepSearchTruncated, setDeepSearchTruncated] = useState<boolean>(false);
  const [sortField, setSortField] = useState<SortField>('name');
  const [sortDir, setSortDir] = useState<SortDir>('asc');

  // Selection & clipboard
  const [selectedPaths, setSelectedPaths] = useState<Set<string>>(new Set());
  const [clipboard, setClipboard] = useState<{ mode: 'copy' | 'move'; paths: string[] } | null>(null);

  // Drag-and-drop & upload progress
  const [isDragging, setIsDragging] = useState<boolean>(false);
  const [uploadProgress, setUploadProgress] = useState<{ active: boolean; percent: number; label: string }>({
    active: false,
    percent: 0,
    label: '',
  });
  const dragDepthRef = useRef(0);
  const fileUploadRef = useRef<HTMLInputElement>(null);
  const folderUploadRef = useRef<HTMLInputElement>(null);

  // Context menu
  const [contextMenu, setContextMenu] = useState<{ x: number; y: number; file: FileItem } | null>(null);

  // Code Editor Modal state
  const [editorState, setEditorState] = useState<{
    path: string;
    name: string;
    content: string;
    originalContent: string;
    permissions?: string;
    saving: boolean;
  } | null>(null);
  const [editorFullscreen, setEditorFullscreen] = useState<boolean>(false);
  const [editorWrap, setEditorWrap] = useState<boolean>(false);
  const [editorFontSize, setEditorFontSize] = useState<number>(13);
  const [editorCursor, setEditorCursor] = useState<{ line: number; col: number }>({ line: 1, col: 1 });
  const [findOpen, setFindOpen] = useState<boolean>(false);
  const [findText, setFindText] = useState<string>('');
  const [replaceText, setReplaceText] = useState<string>('');
  const editorTextRef = useRef<HTMLTextAreaElement>(null);
  const editorGutterRef = useRef<HTMLDivElement>(null);

  // Action Modals
  const [newItemModal, setNewItemModal] = useState<{ kind: 'file' | 'folder'; name: string; content: string } | null>(null);
  const [renameModal, setRenameModal] = useState<{ file: FileItem; newName: string } | null>(null);
  const [chmodModal, setChmodModal] = useState<{
    targets: FileItem[];
    octal: string;
    recursive: boolean;
  } | null>(null);
  const [compressModal, setCompressModal] = useState<{
    paths: string[];
    archiveName: string;
    format: 'zip' | 'tar.gz';
  } | null>(null);
  const [extractModal, setExtractModal] = useState<{ file: FileItem; destination: string } | null>(null);
  const [deleteModal, setDeleteModal] = useState<FileItem[] | null>(null);
  const [previewModal, setPreviewModal] = useState<{ file: FileItem; blobUrl: string; zoomed: boolean } | null>(null);
  const [propertiesModal, setPropertiesModal] = useState<{ loading: boolean; data: FilePropertiesData | null } | null>(null);
  const [wpConfirmModal, setWpConfirmModal] = useState<boolean>(false);
  const [busyAction, setBusyAction] = useState<boolean>(false);

  const fmHeaders = useCallback((json = false): Record<string, string> => {
    const h: Record<string, string> = {};
    const token = localStorage.getItem('hz_token');
    if (token) h['Authorization'] = `Bearer ${token}`;
    if (json) h['Content-Type'] = 'application/json';
    return h;
  }, []);

  const loadDirectory = useCallback(
    async (targetPath: string, pushHistory = true) => {
      setLoading(true);
      setError(null);
      setDeepSearchResults(null);
      setSelectedPaths(new Set());
      try {
        const res = await fetch(
          `${apiBase}/api/v1/website/files?domain=${encodeURIComponent(domain)}&path=${encodeURIComponent(targetPath)}`,
          { headers: fmHeaders() }
        );
        const data = await res.json();
        if (!res.ok) {
          setError(data?.error || `Failed to load directory (${res.status})`);
          setFiles([]);
        } else {
          const resolvedPath = data.path || '';
          setFiles(data.data || []);
          setCurrentPath(resolvedPath);
          setRootPath(data.root || '');
          setIsWordPress(!!data.wordpress);
          if (pushHistory) {
            setHistory((prev) => {
              const trimmed = prev.slice(0, historyIdx + 1);
              if (trimmed[trimmed.length - 1] === resolvedPath) return trimmed;
              const next = [...trimmed, resolvedPath];
              setHistoryIdx(next.length - 1);
              return next;
            });
          }
        }
      } catch {
        setError('Cannot reach the panel API.');
      } finally {
        setLoading(false);
      }
    },
    [apiBase, domain, fmHeaders, historyIdx]
  );

  // Initial load on domain change
  useEffect(() => {
    setHistory([]);
    setHistoryIdx(-1);
    setClipboard(null);
    setSearchQuery('');
    setDeepSearchMode(false);
    setDeepSearchResults(null);
    loadDirectory('', true);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [domain]);

  // Close context menu on click or Escape
  useEffect(() => {
    const onGlobalClick = () => setContextMenu(null);
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setContextMenu(null);
        if (previewModal) {
          URL.revokeObjectURL(previewModal.blobUrl);
          setPreviewModal(null);
        } else if (propertiesModal) setPropertiesModal(null);
        else if (newItemModal) setNewItemModal(null);
        else if (renameModal) setRenameModal(null);
        else if (chmodModal) setChmodModal(null);
        else if (compressModal) setCompressModal(null);
        else if (extractModal) setExtractModal(null);
        else if (deleteModal) setDeleteModal(null);
        else if (wpConfirmModal) setWpConfirmModal(false);
      }
    };
    window.addEventListener('click', onGlobalClick);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('click', onGlobalClick);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [previewModal, propertiesModal, newItemModal, renameModal, chmodModal, compressModal, extractModal, deleteModal, wpConfirmModal]);

  // Deep recursive search effect
  useEffect(() => {
    if (!deepSearchMode) {
      setDeepSearchResults(null);
      return;
    }
    const q = searchQuery.trim();
    if (!q) {
      setDeepSearchResults(null);
      return;
    }
    const timer = setTimeout(async () => {
      setLoading(true);
      try {
        const res = await fetch(
          `${apiBase}/api/v1/website/files?domain=${encodeURIComponent(domain)}&path=${encodeURIComponent(currentPath)}&search=${encodeURIComponent(q)}`,
          { headers: fmHeaders() }
        );
        const data = await res.json();
        if (res.ok) {
          setDeepSearchResults(data.data || []);
          setDeepSearchTruncated(!!data.truncated);
        }
      } catch {
        showToast('Error: recursive search failed');
      } finally {
        setLoading(false);
      }
    }, 300);
    return () => clearTimeout(timer);
  }, [deepSearchMode, searchQuery, currentPath, domain, apiBase, fmHeaders, showToast]);

  const fmPost = useCallback(
    async (body: Record<string, unknown>, okMsg?: string): Promise<boolean> => {
      setBusyAction(true);
      try {
        const res = await fetch(`${apiBase}/api/v1/website/files`, {
          method: 'POST',
          headers: fmHeaders(true),
          body: JSON.stringify({ domain, ...body }),
        });
        const data = await res.json().catch(() => ({}));
        if (!res.ok) {
          showToast(`Error: ${data?.error || res.status}`);
          return false;
        }
        if (okMsg || data?.message) showToast(okMsg || data.message);
        return true;
      } catch {
        showToast('Error: cannot reach the panel API');
        return false;
      } finally {
        setBusyAction(false);
      }
    },
    [apiBase, domain, fmHeaders, showToast]
  );

  const refresh = useCallback(() => {
    loadDirectory(currentPath, false);
  }, [currentPath, loadDirectory]);

  const navigateBack = () => {
    if (historyIdx <= 0) return;
    const prevIdx = historyIdx - 1;
    setHistoryIdx(prevIdx);
    loadDirectory(history[prevIdx], false);
  };

  const navigateForward = () => {
    if (historyIdx >= history.length - 1) return;
    const nextIdx = historyIdx + 1;
    setHistoryIdx(nextIdx);
    loadDirectory(history[nextIdx], false);
  };

  const navigateUp = () => {
    if (!currentPath || currentPath === rootPath) return;
    const parent = currentPath.substring(0, currentPath.lastIndexOf('/')) || rootPath;
    loadDirectory(parent, true);
  };

  // Breadcrumb segments relative to site root
  const breadcrumbs = useMemo(() => {
    const root = rootPath || documentRoot;
    const cur = currentPath || root;
    const rel = cur.startsWith(root) ? cur.slice(root.length) : '';
    const parts = rel.split('/').filter(Boolean);
    const crumbs = [{ label: domain, path: root }];
    let acc = root;
    for (const part of parts) {
      acc = `${acc}/${part}`;
      crumbs.push({ label: part, path: acc });
    }
    return crumbs;
  }, [currentPath, rootPath, documentRoot, domain]);

  // Filtered and sorted file list
  const displayedFiles = useMemo(() => {
    const source = deepSearchMode && deepSearchResults !== null ? deepSearchResults : files;
    let list = source;
    if (!showHidden) {
      list = list.filter((f) => !f.name.startsWith('.'));
    }
    if (!deepSearchMode && searchQuery.trim()) {
      const needle = searchQuery.trim().toLowerCase();
      list = list.filter((f) => f.name.toLowerCase().includes(needle));
    }
    const sorted = [...list].sort((a, b) => {
      if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1;
      let cmp = 0;
      if (sortField === 'name') cmp = a.name.toLowerCase().localeCompare(b.name.toLowerCase());
      else if (sortField === 'size') cmp = a.size - b.size;
      else if (sortField === 'permissions') cmp = a.permissions.localeCompare(b.permissions);
      else if (sortField === 'updated_at') {
        const ta = a.updated_at ? new Date(a.updated_at).getTime() : 0;
        const tb = b.updated_at ? new Date(b.updated_at).getTime() : 0;
        cmp = ta - tb;
      }
      return sortDir === 'asc' ? cmp : -cmp;
    });
    return sorted;
  }, [files, deepSearchMode, deepSearchResults, showHidden, searchQuery, sortField, sortDir]);

  const hiddenCount = useMemo(() => files.filter((f) => f.name.startsWith('.')).length, [files]);

  const stats = useMemo(() => {
    let dirs = 0;
    let fileCount = 0;
    let totalSize = 0;
    let selectedSize = 0;
    for (const f of displayedFiles) {
      if (f.is_dir) dirs++;
      else {
        fileCount++;
        totalSize += f.size;
      }
      if (selectedPaths.has(f.path)) {
        selectedSize += f.size;
      }
    }
    return { dirs, fileCount, totalSize, selectedSize };
  }, [displayedFiles, selectedPaths]);

  const selectedItems = useMemo(
    () => displayedFiles.filter((f) => selectedPaths.has(f.path)),
    [displayedFiles, selectedPaths]
  );

  const toggleSort = (field: SortField) => {
    if (sortField === field) {
      setSortDir((d) => (d === 'asc' ? 'desc' : 'asc'));
    } else {
      setSortField(field);
      setSortDir('asc');
    }
  };

  const toggleSelect = (path: string, e?: React.MouseEvent) => {
    if (e) e.stopPropagation();
    setSelectedPaths((prev) => {
      const next = new Set(prev);
      if (next.has(path)) next.delete(path);
      else next.add(path);
      return next;
    });
  };

  const toggleSelectAll = () => {
    if (selectedPaths.size === displayedFiles.length && displayedFiles.length > 0) {
      setSelectedPaths(new Set());
    } else {
      setSelectedPaths(new Set(displayedFiles.map((f) => f.path)));
    }
  };

  // Open file in editor or image lightbox
  const openFileInEditor = async (path: string, name?: string) => {
    try {
      const res = await fetch(
        `${apiBase}/api/v1/website/files?domain=${encodeURIComponent(domain)}&path=${encodeURIComponent(path)}`,
        { headers: fmHeaders() }
      );
      const data = await res.json();
      if (!res.ok) {
        showToast(`Error: ${data?.error || res.status}`);
        return;
      }
      const content = data.content ?? '';
      setEditorState({
        path: data.path || path,
        name: name || path.split('/').pop() || path,
        content,
        originalContent: content,
        permissions: data.permissions,
        saving: false,
      });
      setFindOpen(false);
      setEditorCursor({ line: 1, col: 1 });
    } catch {
      showToast('Error: cannot open file');
    }
  };

  const openImagePreview = async (file: FileItem) => {
    try {
      const res = await fetch(
        `${apiBase}/api/v1/website/files?domain=${encodeURIComponent(domain)}&path=${encodeURIComponent(file.path)}&preview=1`,
        { headers: fmHeaders() }
      );
      if (!res.ok) {
        showToast('Error: cannot preview image');
        return;
      }
      const blob = await res.blob();
      const blobUrl = URL.createObjectURL(blob);
      setPreviewModal({ file, blobUrl, zoomed: false });
    } catch {
      showToast('Error: preview failed');
    }
  };

  const handleOpenItem = (file: FileItem) => {
    if (file.is_dir) {
      setDeepSearchMode(false);
      setSearchQuery('');
      loadDirectory(file.path, true);
      return;
    }
    if (isImageFile(file.extension)) {
      openImagePreview(file);
      return;
    }
    if (isArchiveFile(file.name)) {
      setExtractModal({ file, destination: currentPath || rootPath });
      return;
    }
    if (isBinaryFile(file.name, file.extension)) {
      downloadFile(file);
      return;
    }
    openFileInEditor(file.path, file.name);
  };

  const downloadFile = async (file: FileItem) => {
    try {
      const res = await fetch(
        `${apiBase}/api/v1/website/files?domain=${encodeURIComponent(domain)}&path=${encodeURIComponent(file.path)}&download=1`,
        { headers: fmHeaders() }
      );
      if (!res.ok) {
        showToast('Error: download failed');
        return;
      }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = file.name;
      document.body.appendChild(a);
      a.click();
      document.body.removeChild(a);
      URL.revokeObjectURL(url);
    } catch {
      showToast('Error: download failed');
    }
  };

  const openProperties = async (file: FileItem) => {
    setPropertiesModal({ loading: true, data: null });
    try {
      const res = await fetch(
        `${apiBase}/api/v1/website/files?domain=${encodeURIComponent(domain)}&path=${encodeURIComponent(file.path)}&info=1`,
        { headers: fmHeaders() }
      );
      const data = await res.json();
      if (res.ok) {
        setPropertiesModal({ loading: false, data });
      } else {
        setPropertiesModal(null);
        showToast(`Error: ${data?.error || 'Could not load properties'}`);
      }
    } catch {
      setPropertiesModal(null);
      showToast('Error: could not load properties');
    }
  };

  // Upload via XHR for real progress tracking
  const uploadFileList = useCallback(
    (fileList: FileList | File[]) => {
      const arr = Array.from(fileList);
      if (arr.length === 0) return;

      const form = new FormData();
      form.append('domain', domain);
      form.append('path', currentPath || rootPath);
      arr.forEach((f) => {
        form.append('files', f);
        const rel = (f as File & { webkitRelativePath?: string }).webkitRelativePath || '';
        form.append('relative_paths', rel);
      });

      setUploadProgress({
        active: true,
        percent: 0,
        label: arr.length === 1 ? `Uploading ${arr[0].name}...` : `Uploading ${arr.length} files...`,
      });

      const xhr = new XMLHttpRequest();
      xhr.open('POST', `${apiBase}/api/v1/website/files`);
      const headers = fmHeaders(false);
      Object.entries(headers).forEach(([k, v]) => xhr.setRequestHeader(k, v));

      xhr.upload.onprogress = (ev) => {
        if (ev.lengthComputable) {
          const pct = Math.round((ev.loaded / ev.total) * 100);
          setUploadProgress((p) => ({ ...p, percent: pct }));
        }
      };

      xhr.onload = () => {
        setUploadProgress({ active: false, percent: 0, label: '' });
        try {
          const data = JSON.parse(xhr.responseText || '{}');
          if (xhr.status >= 200 && xhr.status < 300) {
            showToast(data.message || `Uploaded ${arr.length} file(s)`);
            refresh();
          } else {
            showToast(`Error: ${data?.error || xhr.status}`);
          }
        } catch {
          showToast(xhr.status >= 200 && xhr.status < 300 ? 'Uploaded successfully' : `Upload failed (${xhr.status})`);
          if (xhr.status >= 200 && xhr.status < 300) refresh();
        }
      };

      xhr.onerror = () => {
        setUploadProgress({ active: false, percent: 0, label: '' });
        showToast('Error: upload failed');
      };

      xhr.send(form);
    },
    [apiBase, currentPath, domain, fmHeaders, refresh, rootPath, showToast]
  );

  // Drag and drop handlers
  const handleDragEnter = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    dragDepthRef.current++;
    if (e.dataTransfer.items && e.dataTransfer.items.length > 0) {
      setIsDragging(true);
    }
  };
  const handleDragLeave = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    dragDepthRef.current--;
    if (dragDepthRef.current <= 0) {
      dragDepthRef.current = 0;
      setIsDragging(false);
    }
  };
  const handleDragOver = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
  };
  const handleDrop = (e: React.DragEvent) => {
    e.preventDefault();
    e.stopPropagation();
    dragDepthRef.current = 0;
    setIsDragging(false);
    if (e.dataTransfer.files && e.dataTransfer.files.length > 0) {
      uploadFileList(e.dataTransfer.files);
    }
  };

  // Code Editor actions
  const saveEditorFile = useCallback(
    async (closeAfter = false) => {
      if (!editorState) return;
      setEditorState((prev) => (prev ? { ...prev, saving: true } : null));
      const ok = await fmPost(
        { action: 'save', path: editorState.path, content: editorState.content },
        `Saved ${editorState.name}`
      );
      if (ok) {
        if (closeAfter) {
          setEditorState(null);
          setEditorFullscreen(false);
        } else {
          setEditorState((prev) =>
            prev ? { ...prev, originalContent: prev.content, saving: false } : null
          );
        }
        refresh();
      } else {
        setEditorState((prev) => (prev ? { ...prev, saving: false } : null));
      }
    },
    [editorState, fmPost, refresh]
  );

  const closeEditor = () => {
    if (!editorState) return;
    if (editorState.content !== editorState.originalContent) {
      if (!window.confirm('You have unsaved changes. Discard and close?')) return;
    }
    setEditorState(null);
    setEditorFullscreen(false);
  };

  const handleEditorKeyDown = (e: React.KeyboardEvent<HTMLTextAreaElement>) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's') {
      e.preventDefault();
      saveEditorFile(false);
      return;
    }
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'f') {
      e.preventDefault();
      setFindOpen((v) => !v);
      return;
    }
    if (e.key === 'Tab') {
      e.preventDefault();
      const ta = e.currentTarget;
      const start = ta.selectionStart;
      const end = ta.selectionEnd;
      if (!editorState) return;
      const updated = editorState.content.substring(0, start) + '  ' + editorState.content.substring(end);
      setEditorState({ ...editorState, content: updated });
      requestAnimationFrame(() => {
        ta.selectionStart = ta.selectionEnd = start + 2;
      });
    }
  };

  const updateEditorCursor = (ta: HTMLTextAreaElement) => {
    const pos = ta.selectionStart;
    const before = ta.value.substring(0, pos);
    const lines = before.split('\n');
    setEditorCursor({ line: lines.length, col: lines[lines.length - 1].length + 1 });
  };

  const findMatchesCount = useMemo(() => {
    if (!editorState || !findText) return 0;
    const escaped = findText.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const matches = editorState.content.match(new RegExp(escaped, 'gi'));
    return matches ? matches.length : 0;
  }, [editorState, findText]);

  const handleReplaceAll = () => {
    if (!editorState || !findText) return;
    const escaped = findText.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const updated = editorState.content.replace(new RegExp(escaped, 'g'), replaceText);
    setEditorState({ ...editorState, content: updated });
    showToast(`Replaced occurrences of "${findText}"`);
  };

  // Clipboard actions
  const copyToClipboard = (paths: string[], mode: 'copy' | 'move') => {
    setClipboard({ mode, paths });
    showToast(`${mode === 'copy' ? 'Copied' : 'Cut'} ${paths.length} item(s). Navigate to destination and click Paste.`);
  };

  const handlePasteHere = async () => {
    if (!clipboard || clipboard.paths.length === 0) return;
    const ok = await fmPost({
      action: clipboard.mode,
      paths: clipboard.paths,
      destination: currentPath || rootPath,
    });
    if (ok) {
      if (clipboard.mode === 'move') setClipboard(null);
      refresh();
    }
  };

  const handleDuplicate = async (file: FileItem) => {
    const parent = file.path.substring(0, file.path.lastIndexOf('/')) || rootPath;
    if (await fmPost({ action: 'copy', paths: [file.path], destination: parent }, `Duplicated ${file.name}`)) {
      refresh();
    }
  };

  // Chmod bit helper
  const togglePermBit = (bit: number) => {
    if (!chmodModal) return;
    const cur = parseInt(chmodModal.octal.replace(/^0+/, '') || '0', 8);
    const next = cur ^ bit;
    setChmodModal({ ...chmodModal, octal: '0' + next.toString(8).padStart(3, '0') });
  };

  const hasPermBit = (octal: string, bit: number) => {
    const cur = parseInt(octal.replace(/^0+/, '') || '0', 8);
    return (cur & bit) !== 0;
  };

  // Quick stack shortcuts
  const quickShortcuts = useMemo(() => {
    const root = rootPath || documentRoot;
    if (siteType === 'wordpress') {
      return [
        { label: 'wp-config.php', path: `${root}/wp-config.php`, isFile: true },
        { label: 'themes', path: `${root}/wp-content/themes`, isFile: false },
        { label: 'plugins', path: `${root}/wp-content/plugins`, isFile: false },
        { label: 'uploads', path: `${root}/wp-content/uploads`, isFile: false },
        { label: '.htaccess', path: `${root}/.htaccess`, isFile: true },
      ];
    }
    if (siteType === 'laravel') {
      return [
        { label: '.env', path: `${root}/.env`, isFile: true },
        { label: 'public', path: `${root}/public`, isFile: false },
        { label: 'routes', path: `${root}/routes`, isFile: false },
        { label: 'storage', path: `${root}/storage`, isFile: false },
      ];
    }
    return [
      { label: 'index.php', path: `${root}/index.php`, isFile: true },
      { label: 'index.html', path: `${root}/index.html`, isFile: true },
    ];
  }, [rootPath, documentRoot, siteType]);

  const openContextMenu = (e: React.MouseEvent, file: FileItem) => {
    e.preventDefault();
    e.stopPropagation();
    const menuW = 210;
    const menuH = 340;
    const x = Math.min(e.clientX, window.innerWidth - menuW - 12);
    const y = Math.min(e.clientY, window.innerHeight - menuH - 12);
    setContextMenu({ x: Math.max(8, x), y: Math.max(8, y), file });
  };

  const SortIcon = ({ field }: { field: SortField }) => {
    if (sortField !== field) return <ArrowUpDown className="w-3 h-3 opacity-35" />;
    return sortDir === 'asc' ? <ChevronUp className="w-3.5 h-3.5 text-cyan-400" /> : <ChevronDown className="w-3.5 h-3.5 text-cyan-400" />;
  };

  const editorLineCount = useMemo(
    () => (editorState ? editorState.content.split('\n').length : 0),
    [editorState]
  );

  return (
    <div
      className="space-y-3 relative select-none"
      onDragEnter={handleDragEnter}
      onDragLeave={handleDragLeave}
      onDragOver={handleDragOver}
      onDrop={handleDrop}
    >
      {/* Hidden File & Folder Upload Inputs */}
      <input
        ref={fileUploadRef}
        type="file"
        multiple
        className="hidden"
        onChange={(e) => {
          if (e.target.files) uploadFileList(e.target.files);
          e.target.value = '';
        }}
      />
      <input
        ref={folderUploadRef}
        type="file"
        multiple
        // @ts-expect-error webkitdirectory is supported in Chromium/Firefox/Safari
        webkitdirectory=""
        className="hidden"
        onChange={(e) => {
          if (e.target.files) uploadFileList(e.target.files);
          e.target.value = '';
        }}
      />

      {/* Drag-and-Drop Overlay */}
      {isDragging && (
        <div className="fixed inset-0 z-50 bg-slate-950/75 backdrop-blur-sm flex items-center justify-center p-6 pointer-events-none">
          <div className="border-2 border-dashed border-cyan-400 bg-slate-900/95 rounded-3xl p-12 text-center shadow-2xl shadow-cyan-500/20 max-w-md w-full">
            <div className="w-16 h-16 rounded-2xl bg-cyan-500/15 border border-cyan-400/40 flex items-center justify-center mx-auto mb-4">
              <Upload className="w-8 h-8 text-cyan-400 animate-bounce" />
            </div>
            <h3 className="text-lg font-extrabold text-white">Drop files to upload</h3>
            <p className="text-xs text-slate-400 font-mono mt-2 truncate">
              Target: {currentPath || documentRoot}
            </p>
          </div>
        </div>
      )}

      {/* TOP NAVIGATION + ACTION TOOLBAR */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-2xl p-4 space-y-3 shadow-xl">
        {/* Row 1: Nav controls + Breadcrumbs + Primary Actions */}
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-1.5 flex-wrap min-w-0">
            <button
              onClick={navigateBack}
              disabled={historyIdx <= 0}
              title="Back"
              className="p-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 disabled:opacity-35 disabled:cursor-not-allowed cursor-pointer border border-slate-700/70 transition-colors"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
            </button>
            <button
              onClick={navigateForward}
              disabled={historyIdx >= history.length - 1}
              title="Forward"
              className="p-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 disabled:opacity-35 disabled:cursor-not-allowed cursor-pointer border border-slate-700/70 transition-colors"
            >
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
            <button
              onClick={navigateUp}
              disabled={!currentPath || currentPath === rootPath}
              title="Parent Folder"
              className="p-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-200 disabled:opacity-35 disabled:cursor-not-allowed cursor-pointer border border-slate-700/70 transition-colors"
            >
              <ArrowUp className="w-3.5 h-3.5" />
            </button>
            <button
              onClick={() => loadDirectory(rootPath || '', true)}
              title="Site Root"
              className="p-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-amber-400 cursor-pointer border border-slate-700/70 transition-colors"
            >
              <Home className="w-3.5 h-3.5" />
            </button>

            {/* Interactive Breadcrumb Bar */}
            <div className="flex items-center gap-1 bg-slate-950/90 border border-slate-800 rounded-xl px-3 py-1.5 ml-1 overflow-x-auto max-w-full">
              {breadcrumbs.map((crumb, idx) => (
                <React.Fragment key={crumb.path}>
                  {idx > 0 && <ChevronRight className="w-3.5 h-3.5 text-slate-600 shrink-0" />}
                  <button
                    onClick={() => loadDirectory(crumb.path, true)}
                    className={`text-xs font-mono px-1.5 py-0.5 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                      idx === breadcrumbs.length - 1
                        ? 'text-cyan-400 font-bold bg-cyan-500/10'
                        : 'text-slate-300 hover:text-white hover:bg-slate-800'
                    }`}
                  >
                    {crumb.label}
                  </button>
                </React.Fragment>
              ))}
              <button
                onClick={() => {
                  navigator.clipboard.writeText(currentPath || documentRoot);
                  showToast('Copied current path to clipboard');
                }}
                title="Copy full path"
                className="ml-1.5 p-1 text-slate-500 hover:text-cyan-400 cursor-pointer"
              >
                <Copy className="w-3 h-3" />
              </button>
            </div>
          </div>

          {/* Primary Creation & Upload Buttons */}
          <div className="flex flex-wrap items-center gap-2 text-xs font-bold">
            {!isWordPress && siteType === 'wordpress' && (
              <button
                onClick={() => setWpConfirmModal(true)}
                className="bg-emerald-500 hover:bg-emerald-400 text-slate-950 px-3 py-2 rounded-xl cursor-pointer flex items-center gap-1.5 shadow-md shadow-emerald-500/20 transition-all"
              >
                <Sparkles className="w-3.5 h-3.5" /> Install WP Core
              </button>
            )}
            <button
              onClick={() => setNewItemModal({ kind: 'file', name: '', content: '' })}
              className="bg-slate-800 hover:bg-slate-700 text-slate-100 px-3 py-2 rounded-xl border border-slate-700 cursor-pointer flex items-center gap-1.5 transition-all"
            >
              <FilePlus className="w-3.5 h-3.5 text-cyan-400" /> New File
            </button>
            <button
              onClick={() => setNewItemModal({ kind: 'folder', name: '', content: '' })}
              className="bg-slate-800 hover:bg-slate-700 text-slate-100 px-3 py-2 rounded-xl border border-slate-700 cursor-pointer flex items-center gap-1.5 transition-all"
            >
              <FolderPlus className="w-3.5 h-3.5 text-amber-400" /> New Folder
            </button>
            <button
              onClick={() => fileUploadRef.current?.click()}
              className="bg-cyan-500 hover:bg-cyan-400 text-slate-950 px-3.5 py-2 rounded-xl cursor-pointer flex items-center gap-1.5 shadow-md shadow-cyan-500/20 transition-all"
            >
              <Upload className="w-3.5 h-3.5" /> Upload
            </button>
            <button
              onClick={() => folderUploadRef.current?.click()}
              title="Upload entire folder structure"
              className="bg-slate-800 hover:bg-slate-700 text-slate-200 px-3 py-2 rounded-xl border border-slate-700 cursor-pointer flex items-center gap-1.5 transition-all"
            >
              <FolderOpen className="w-3.5 h-3.5 text-cyan-400" /> Folder
            </button>
            <button
              onClick={refresh}
              title="Refresh"
              className="p-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-slate-300 border border-slate-700 cursor-pointer transition-all"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin text-cyan-400' : ''}`} />
            </button>
          </div>
        </div>

        {/* Row 2: Search + Quick Shortcuts + View/Hidden Toggles */}
        <div className="flex flex-wrap items-center justify-between gap-3 pt-2 border-t border-slate-800/80">
          {/* Search Input + Deep Search Toggle */}
          <div className="flex items-center gap-2 flex-1 min-w-[240px] max-w-md">
            <div className="relative flex-1">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder={deepSearchMode ? 'Search all subfolders...' : 'Filter current folder...'}
                className="w-full bg-slate-950 border border-slate-800 focus:border-cyan-500 rounded-xl pl-9 pr-8 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 outline-none transition-colors"
              />
              {searchQuery && (
                <button
                  onClick={() => setSearchQuery('')}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-500 hover:text-white cursor-pointer"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
            <button
              onClick={() => setDeepSearchMode((v) => !v)}
              title="Search recursively inside all subfolders"
              className={`px-2.5 py-1.5 rounded-xl text-[11px] font-bold border transition-all cursor-pointer whitespace-nowrap ${
                deepSearchMode
                  ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40'
                  : 'bg-slate-950 text-slate-400 border-slate-800 hover:text-slate-200'
              }`}
            >
              Subfolders
            </button>
          </div>

          {/* Quick Jump Pills */}
          <div className="flex items-center gap-1.5 flex-wrap">
            <span className="text-[10px] uppercase tracking-wider font-bold text-slate-500 mr-1">Quick:</span>
            {quickShortcuts.map((sc) => (
              <button
                key={sc.label}
                onClick={() => (sc.isFile ? openFileInEditor(sc.path, sc.label) : loadDirectory(sc.path, true))}
                className="text-[11px] font-mono bg-slate-950 hover:bg-slate-800 text-slate-300 hover:text-cyan-300 border border-slate-800 hover:border-cyan-500/30 px-2.5 py-1 rounded-lg transition-all cursor-pointer flex items-center gap-1"
              >
                {sc.isFile ? <FileCode className="w-3 h-3 text-cyan-400" /> : <Folder className="w-3 h-3 text-amber-400" />}
                <span>{sc.label}</span>
              </button>
            ))}
          </div>

          {/* Hidden Files + View Mode */}
          <div className="flex items-center gap-2">
            <button
              onClick={() => setShowHidden((v) => !v)}
              title={showHidden ? 'Hide dotfiles (.env, .htaccess)' : 'Show hidden dotfiles'}
              className={`px-2.5 py-1.5 rounded-xl text-[11px] font-semibold border flex items-center gap-1.5 cursor-pointer transition-all ${
                showHidden
                  ? 'bg-slate-800 text-slate-200 border-slate-700'
                  : 'bg-slate-950 text-slate-500 border-slate-800 hover:text-slate-300'
              }`}
            >
              {showHidden ? <Eye className="w-3.5 h-3.5 text-cyan-400" /> : <EyeOff className="w-3.5 h-3.5" />}
              <span>Dotfiles{hiddenCount > 0 ? ` (${hiddenCount})` : ''}</span>
            </button>

            <div className="flex items-center bg-slate-950 p-1 rounded-xl border border-slate-800">
              <button
                onClick={() => setViewMode('list')}
                title="List View"
                className={`p-1.5 rounded-lg cursor-pointer transition-colors ${
                  viewMode === 'list' ? 'bg-cyan-500 text-slate-950' : 'text-slate-400 hover:text-white'
                }`}
              >
                <List className="w-3.5 h-3.5" />
              </button>
              <button
                onClick={() => setViewMode('grid')}
                title="Grid View"
                className={`p-1.5 rounded-lg cursor-pointer transition-colors ${
                  viewMode === 'grid' ? 'bg-cyan-500 text-slate-950' : 'text-slate-400 hover:text-white'
                }`}
              >
                <LayoutGrid className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* UPLOAD PROGRESS BAR */}
      {uploadProgress.active && (
        <div className="bg-slate-900 border border-cyan-500/40 rounded-2xl p-3.5 space-y-2 shadow-lg">
          <div className="flex items-center justify-between text-xs font-mono">
            <span className="text-cyan-300 font-bold flex items-center gap-2">
              <Upload className="w-3.5 h-3.5 animate-pulse" /> {uploadProgress.label}
            </span>
            <span className="text-white font-bold">{uploadProgress.percent}%</span>
          </div>
          <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden">
            <div
              className="h-full bg-gradient-to-r from-cyan-500 to-emerald-400 transition-all duration-150"
              style={{ width: `${uploadProgress.percent}%` }}
            />
          </div>
        </div>
      )}

      {/* CLIPBOARD BANNER (PASTE HERE) */}
      {clipboard && (
        <div className="bg-indigo-500/10 border border-indigo-500/30 rounded-2xl px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2 text-xs text-indigo-200">
            {clipboard.mode === 'copy' ? <Copy className="w-4 h-4 text-indigo-400" /> : <Scissors className="w-4 h-4 text-amber-400" />}
            <span>
              <strong>{clipboard.paths.length} item(s)</strong> ready to{' '}
              {clipboard.mode === 'copy' ? 'copy' : 'move'} into{' '}
              <code className="text-cyan-300 font-mono">{breadcrumbs[breadcrumbs.length - 1]?.label}</code>
            </span>
          </div>
          <div className="flex items-center gap-2">
            <button
              onClick={handlePasteHere}
              disabled={busyAction}
              className="bg-indigo-500 hover:bg-indigo-400 text-white text-xs font-bold px-3.5 py-1.5 rounded-xl flex items-center gap-1.5 cursor-pointer shadow-md"
            >
              <ClipboardPaste className="w-3.5 h-3.5" /> Paste Here
            </button>
            <button
              onClick={() => setClipboard(null)}
              className="bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold px-3 py-1.5 rounded-xl cursor-pointer"
            >
              Cancel
            </button>
          </div>
        </div>
      )}

      {/* MULTI-SELECT BULK ACTION BAR */}
      {selectedPaths.size > 0 && (
        <div className="bg-cyan-500/10 border border-cyan-500/30 rounded-2xl px-4 py-2.5 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 text-xs">
            <span className="bg-cyan-500 text-slate-950 font-extrabold px-2.5 py-0.5 rounded-full">
              {selectedPaths.size} selected
            </span>
            <span className="text-slate-300 font-mono">({formatBytes(stats.selectedSize)})</span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 text-xs font-bold">
            <button
              onClick={() => copyToClipboard(Array.from(selectedPaths), 'copy')}
              className="bg-slate-900 hover:bg-slate-800 text-slate-200 px-3 py-1.5 rounded-xl border border-slate-700 flex items-center gap-1.5 cursor-pointer"
            >
              <Copy className="w-3.5 h-3.5 text-cyan-400" /> Copy
            </button>
            <button
              onClick={() => copyToClipboard(Array.from(selectedPaths), 'move')}
              className="bg-slate-900 hover:bg-slate-800 text-slate-200 px-3 py-1.5 rounded-xl border border-slate-700 flex items-center gap-1.5 cursor-pointer"
            >
              <Scissors className="w-3.5 h-3.5 text-amber-400" /> Cut / Move
            </button>
            <button
              onClick={() =>
                setCompressModal({
                  paths: Array.from(selectedPaths),
                  archiveName: selectedItems.length === 1 ? selectedItems[0].name : `${domain}-archive`,
                  format: 'zip',
                })
              }
              className="bg-slate-900 hover:bg-slate-800 text-slate-200 px-3 py-1.5 rounded-xl border border-slate-700 flex items-center gap-1.5 cursor-pointer"
            >
              <Archive className="w-3.5 h-3.5 text-orange-400" /> Compress
            </button>
            <button
              onClick={() =>
                setChmodModal({
                  targets: selectedItems,
                  octal: selectedItems[0]?.permissions || '0644',
                  recursive: false,
                })
              }
              className="bg-slate-900 hover:bg-slate-800 text-slate-200 px-3 py-1.5 rounded-xl border border-slate-700 flex items-center gap-1.5 cursor-pointer"
            >
              <Shield className="w-3.5 h-3.5 text-emerald-400" /> Permissions
            </button>
            <button
              onClick={() => setDeleteModal(selectedItems)}
              className="bg-rose-500/20 hover:bg-rose-500/30 text-rose-300 px-3 py-1.5 rounded-xl border border-rose-500/40 flex items-center gap-1.5 cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" /> Delete
            </button>
            <button
              onClick={() => setSelectedPaths(new Set())}
              className="text-slate-400 hover:text-white px-2 py-1.5 cursor-pointer"
            >
              Clear
            </button>
          </div>
        </div>
      )}

      {/* DEEP SEARCH BANNER */}
      {deepSearchMode && deepSearchResults !== null && (
        <div className="bg-slate-900/90 border border-cyan-500/30 rounded-xl px-4 py-2 flex items-center justify-between text-xs">
          <span className="text-cyan-300 font-mono">
            Found <strong>{displayedFiles.length}</strong> match(es) for "{searchQuery}"
            {deepSearchTruncated ? ' (showing first 200)' : ''}
          </span>
          <button
            onClick={() => {
              setDeepSearchMode(false);
              setSearchQuery('');
              setDeepSearchResults(null);
            }}
            className="text-slate-400 hover:text-white font-semibold cursor-pointer"
          >
            Exit Search
          </button>
        </div>
      )}

      {/* ERROR DISPLAY */}
      {error && (
        <div className="bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs font-mono p-3.5 rounded-xl flex items-center gap-2">
          <AlertTriangle className="w-4 h-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* FILE EXPLORER AREA: LIST VIEW */}
      {viewMode === 'list' && (
        <div className="bg-slate-900/80 border border-slate-800 rounded-2xl overflow-hidden shadow-xl">
          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/90 text-slate-400 border-b border-slate-800 uppercase tracking-wider font-mono text-[11px]">
                <tr>
                  <th className="py-3 px-3.5 w-10">
                    <input
                      type="checkbox"
                      checked={displayedFiles.length > 0 && selectedPaths.size === displayedFiles.length}
                      onChange={toggleSelectAll}
                      className="rounded border-slate-600 bg-slate-900 accent-cyan-500 cursor-pointer"
                    />
                  </th>
                  <th className="py-3 px-3">
                    <button onClick={() => toggleSort('name')} className="flex items-center gap-1.5 hover:text-white cursor-pointer uppercase">
                      <span>Name</span>
                      <SortIcon field="name" />
                    </button>
                  </th>
                  <th className="py-3 px-3">
                    <button onClick={() => toggleSort('size')} className="flex items-center gap-1.5 hover:text-white cursor-pointer uppercase">
                      <span>Size</span>
                      <SortIcon field="size" />
                    </button>
                  </th>
                  <th className="py-3 px-3">
                    <button onClick={() => toggleSort('permissions')} className="flex items-center gap-1.5 hover:text-white cursor-pointer uppercase">
                      <span>Permissions</span>
                      <SortIcon field="permissions" />
                    </button>
                  </th>
                  <th className="py-3 px-3 hidden md:table-cell">
                    <button onClick={() => toggleSort('updated_at')} className="flex items-center gap-1.5 hover:text-white cursor-pointer uppercase">
                      <span>Modified</span>
                      <SortIcon field="updated_at" />
                    </button>
                  </th>
                  <th className="py-3 px-4 text-right">Actions</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/60 text-slate-200">
                {loading && displayedFiles.length === 0 && (
                  <tr>
                    <td colSpan={6} className="p-10 text-center text-slate-400 font-mono">
                      <RefreshCw className="w-5 h-5 animate-spin text-cyan-400 mx-auto mb-2" />
                      Loading directory...
                    </td>
                  </tr>
                )}
                {!loading && displayedFiles.length === 0 && (
                  <tr>
                    <td colSpan={6} className="p-12 text-center">
                      <FolderOpen className="w-10 h-10 text-slate-600 mx-auto mb-3" />
                      <p className="text-sm font-semibold text-slate-400">
                        {searchQuery ? `No files match "${searchQuery}"` : 'This folder is empty'}
                      </p>
                      <p className="text-xs text-slate-500 mt-1">
                        Drag & drop files here to upload, or create a new file/folder above.
                      </p>
                    </td>
                  </tr>
                )}
                {displayedFiles.map((file) => {
                  const isSelected = selectedPaths.has(file.path);
                  const mod = formatRelativeDate(file.updated_at);
                  const relParent =
                    deepSearchMode && rootPath && file.path.startsWith(rootPath)
                      ? file.path.slice(rootPath.length).replace(/\/[^/]+$/, '') || '/'
                      : null;

                  return (
                    <tr
                      key={file.path}
                      onContextMenu={(e) => openContextMenu(e, file)}
                      onDoubleClick={() => handleOpenItem(file)}
                      className={`group transition-colors ${
                        isSelected ? 'bg-cyan-500/10' : 'hover:bg-slate-800/45'
                      }`}
                    >
                      <td className="py-2.5 px-3.5">
                        <input
                          type="checkbox"
                          checked={isSelected}
                          onChange={() => toggleSelect(file.path)}
                          className="rounded border-slate-600 bg-slate-900 accent-cyan-500 cursor-pointer"
                        />
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="flex items-center gap-2.5 min-w-0">
                          {renderFileIcon(file)}
                          <div className="min-w-0">
                            <button
                              onClick={() => handleOpenItem(file)}
                              className="font-mono font-semibold text-slate-100 hover:text-cyan-300 cursor-pointer truncate block max-w-[320px] sm:max-w-[420px] text-left"
                              title={file.path}
                            >
                              {file.name}
                            </button>
                            {relParent && (
                              <span className="text-[10px] font-mono text-slate-500 block truncate">
                                {relParent}
                              </span>
                            )}
                          </div>
                        </div>
                      </td>
                      <td className="py-2.5 px-3 font-mono text-slate-400 whitespace-nowrap">
                        {file.is_dir ? <span className="text-slate-600">Folder</span> : formatBytes(file.size)}
                      </td>
                      <td className="py-2.5 px-3">
                        <button
                          onClick={() =>
                            setChmodModal({ targets: [file], octal: file.permissions, recursive: false })
                          }
                          title={`Click to change permissions (${octalToSymbolic(file.permissions)})`}
                          className="font-mono text-[11px] bg-slate-950 hover:bg-slate-800 text-slate-300 hover:text-emerald-300 border border-slate-800 hover:border-emerald-500/40 px-2 py-0.5 rounded-md cursor-pointer transition-colors"
                        >
                          {file.permissions}
                        </button>
                      </td>
                      <td className="py-2.5 px-3 text-slate-400 font-mono whitespace-nowrap hidden md:table-cell" title={mod.full}>
                        {mod.short}
                      </td>
                      <td className="py-2.5 px-4 text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1">
                          <button
                            onClick={() => handleOpenItem(file)}
                            title={
                              file.is_dir
                                ? 'Open folder'
                                : isImageFile(file.extension)
                                ? 'Preview image'
                                : isArchiveFile(file.name)
                                ? 'Extract archive'
                                : 'Edit file'
                            }
                            className="p-1.5 rounded-lg bg-slate-800/80 hover:bg-cyan-500/20 text-cyan-400 cursor-pointer transition-colors"
                          >
                            {file.is_dir ? (
                              <FolderOpen className="w-3.5 h-3.5" />
                            ) : isImageFile(file.extension) ? (
                              <Eye className="w-3.5 h-3.5" />
                            ) : isArchiveFile(file.name) ? (
                              <PackageOpen className="w-3.5 h-3.5" />
                            ) : (
                              <Edit3 className="w-3.5 h-3.5" />
                            )}
                          </button>
                          {!file.is_dir && (
                            <button
                              onClick={() => downloadFile(file)}
                              title="Download"
                              className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-white cursor-pointer transition-colors"
                            >
                              <Download className="w-3.5 h-3.5" />
                            </button>
                          )}
                          <button
                            onClick={() => setRenameModal({ file, newName: file.name })}
                            title="Rename"
                            className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-amber-300 cursor-pointer transition-colors"
                          >
                            <FileText className="w-3.5 h-3.5" />
                          </button>
                          <button
                            onClick={() => openProperties(file)}
                            title="Properties"
                            className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-cyan-300 cursor-pointer transition-colors"
                          >
                            <Info className="w-3.5 h-3.5" />
                          </button>
                          <button
                            onClick={() => setDeleteModal([file])}
                            title="Delete"
                            className="p-1.5 rounded-lg hover:bg-rose-500/20 text-slate-400 hover:text-rose-400 cursor-pointer transition-colors"
                          >
                            <Trash2 className="w-3.5 h-3.5" />
                          </button>
                          <button
                            onClick={(e) => openContextMenu(e, file)}
                            title="More actions"
                            className="p-1.5 rounded-lg hover:bg-slate-800 text-slate-400 hover:text-white cursor-pointer transition-colors"
                          >
                            <MoreVertical className="w-3.5 h-3.5" />
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {/* FILE EXPLORER AREA: GRID VIEW */}
      {viewMode === 'grid' && (
        <div className="bg-slate-900/60 border border-slate-800 rounded-2xl p-4 shadow-xl">
          {displayedFiles.length === 0 && !loading ? (
            <div className="p-12 text-center">
              <FolderOpen className="w-10 h-10 text-slate-600 mx-auto mb-3" />
              <p className="text-sm font-semibold text-slate-400">
                {searchQuery ? `No files match "${searchQuery}"` : 'This folder is empty'}
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-2 sm:grid-cols-3 md:grid-cols-4 lg:grid-cols-5 xl:grid-cols-6 gap-3">
              {displayedFiles.map((file) => {
                const isSelected = selectedPaths.has(file.path);
                return (
                  <div
                    key={file.path}
                    onClick={() => toggleSelect(file.path)}
                    onDoubleClick={() => handleOpenItem(file)}
                    onContextMenu={(e) => openContextMenu(e, file)}
                    className={`group relative rounded-2xl p-3.5 border transition-all cursor-pointer flex flex-col items-center text-center gap-2 ${
                      isSelected
                        ? 'bg-cyan-500/15 border-cyan-500/50 shadow-lg shadow-cyan-500/10'
                        : 'bg-slate-950/70 border-slate-800 hover:border-slate-700 hover:bg-slate-900'
                    }`}
                  >
                    <input
                      type="checkbox"
                      checked={isSelected}
                      onChange={() => {}}
                      onClick={(e) => toggleSelect(file.path, e)}
                      className="absolute top-2.5 left-2.5 rounded border-slate-600 accent-cyan-500 cursor-pointer"
                    />
                    <button
                      onClick={(e) => openContextMenu(e, file)}
                      className="absolute top-2 right-2 p-1 rounded-lg text-slate-500 hover:text-white hover:bg-slate-800 opacity-0 group-hover:opacity-100 transition-opacity cursor-pointer"
                    >
                      <MoreVertical className="w-3.5 h-3.5" />
                    </button>

                    <div className="w-12 h-12 rounded-2xl bg-slate-900 border border-slate-800 flex items-center justify-center mt-2">
                      {renderFileIcon(file, 'w-6 h-6')}
                    </div>
                    <div className="w-full min-w-0">
                      <p className="text-xs font-mono font-semibold text-slate-100 truncate" title={file.name}>
                        {file.name}
                      </p>
                      <p className="text-[10px] font-mono text-slate-500 mt-0.5">
                        {file.is_dir ? 'Folder' : formatBytes(file.size)} · {file.permissions}
                      </p>
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>
      )}

      {/* FOOTER STATUS BAR */}
      <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-2 bg-slate-950/80 border border-slate-800/80 rounded-xl text-[11px] font-mono text-slate-400">
        <div className="flex items-center gap-4 flex-wrap">
          <span className="flex items-center gap-1.5">
            <HardDrive className="w-3.5 h-3.5 text-cyan-400" />
            {stats.dirs} folder(s), {stats.fileCount} file(s)
          </span>
          <span>Total: {formatBytes(stats.totalSize)}</span>
        </div>
        <div className="text-slate-500 hidden sm:block">
          Tip: Drag & drop files to upload · Right-click any item for menu · Double-click to open
        </div>
      </div>

      {/* RIGHT-CLICK CONTEXT MENU */}
      {contextMenu && (
        <div
          style={{ top: contextMenu.y, left: contextMenu.x }}
          onClick={(e) => e.stopPropagation()}
          className="fixed z-50 w-52 bg-slate-900 border border-slate-700 rounded-2xl shadow-2xl py-1.5 text-xs font-medium text-slate-200 animate-fade-in"
        >
          <div className="px-3 py-1.5 border-b border-slate-800 text-[11px] font-mono text-slate-400 truncate">
            {contextMenu.file.name}
          </div>
          <button
            onClick={() => {
              const f = contextMenu.file;
              setContextMenu(null);
              handleOpenItem(f);
            }}
            className="w-full px-3 py-2 hover:bg-slate-800 flex items-center gap-2.5 text-cyan-300 font-semibold cursor-pointer"
          >
            {contextMenu.file.is_dir ? <FolderOpen className="w-3.5 h-3.5" /> : <Edit3 className="w-3.5 h-3.5" />}
            <span>
              {contextMenu.file.is_dir
                ? 'Open Folder'
                : isImageFile(contextMenu.file.extension)
                ? 'Preview Image'
                : 'Edit File'}
            </span>
          </button>

          {!contextMenu.file.is_dir && (
            <button
              onClick={() => {
                const f = contextMenu.file;
                setContextMenu(null);
                downloadFile(f);
              }}
              className="w-full px-3 py-2 hover:bg-slate-800 flex items-center gap-2.5 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-slate-400" /> Download
            </button>
          )}

          {isArchiveFile(contextMenu.file.name) && (
            <button
              onClick={() => {
                const f = contextMenu.file;
                setContextMenu(null);
                setExtractModal({ file: f, destination: currentPath || rootPath });
              }}
              className="w-full px-3 py-2 hover:bg-slate-800 flex items-center gap-2.5 text-emerald-300 cursor-pointer"
            >
              <PackageOpen className="w-3.5 h-3.5" /> Extract Archive...
            </button>
          )}

          <button
            onClick={() => {
              const f = contextMenu.file;
              setContextMenu(null);
              setCompressModal({ paths: [f.path], archiveName: f.name, format: 'zip' });
            }}
            className="w-full px-3 py-2 hover:bg-slate-800 flex items-center gap-2.5 cursor-pointer"
          >
            <Archive className="w-3.5 h-3.5 text-orange-400" /> Compress...
          </button>

          <div className="my-1 border-t border-slate-800" />

          <button
            onClick={() => {
              const f = contextMenu.file;
              setContextMenu(null);
              copyToClipboard([f.path], 'copy');
            }}
            className="w-full px-3 py-2 hover:bg-slate-800 flex items-center gap-2.5 cursor-pointer"
          >
            <Copy className="w-3.5 h-3.5 text-slate-400" /> Copy
          </button>
          <button
            onClick={() => {
              const f = contextMenu.file;
              setContextMenu(null);
              copyToClipboard([f.path], 'move');
            }}
            className="w-full px-3 py-2 hover:bg-slate-800 flex items-center gap-2.5 cursor-pointer"
          >
            <Scissors className="w-3.5 h-3.5 text-slate-400" /> Cut / Move
          </button>
          <button
            onClick={() => {
              const f = contextMenu.file;
              setContextMenu(null);
              handleDuplicate(f);
            }}
            className="w-full px-3 py-2 hover:bg-slate-800 flex items-center gap-2.5 cursor-pointer"
          >
            <CopyCheck className="w-3.5 h-3.5 text-slate-400" /> Duplicate Here
          </button>
          <button
            onClick={() => {
              const f = contextMenu.file;
              setContextMenu(null);
              setRenameModal({ file: f, newName: f.name });
            }}
            className="w-full px-3 py-2 hover:bg-slate-800 flex items-center gap-2.5 cursor-pointer"
          >
            <FileText className="w-3.5 h-3.5 text-amber-400" /> Rename
          </button>
          <button
            onClick={() => {
              const f = contextMenu.file;
              setContextMenu(null);
              setChmodModal({ targets: [f], octal: f.permissions, recursive: false });
            }}
            className="w-full px-3 py-2 hover:bg-slate-800 flex items-center gap-2.5 cursor-pointer"
          >
            <Shield className="w-3.5 h-3.5 text-emerald-400" /> Permissions ({contextMenu.file.permissions})
          </button>
          <button
            onClick={() => {
              const f = contextMenu.file;
              setContextMenu(null);
              navigator.clipboard.writeText(f.path);
              showToast('Copied file path');
            }}
            className="w-full px-3 py-2 hover:bg-slate-800 flex items-center gap-2.5 cursor-pointer"
          >
            <Copy className="w-3.5 h-3.5 text-slate-400" /> Copy Full Path
          </button>
          <button
            onClick={() => {
              const f = contextMenu.file;
              setContextMenu(null);
              openProperties(f);
            }}
            className="w-full px-3 py-2 hover:bg-slate-800 flex items-center gap-2.5 cursor-pointer"
          >
            <Info className="w-3.5 h-3.5 text-cyan-400" /> Properties
          </button>

          <div className="my-1 border-t border-slate-800" />

          <button
            onClick={() => {
              const f = contextMenu.file;
              setContextMenu(null);
              setDeleteModal([f]);
            }}
            className="w-full px-3 py-2 hover:bg-rose-500/20 text-rose-400 flex items-center gap-2.5 cursor-pointer"
          >
            <Trash2 className="w-3.5 h-3.5" /> Delete
          </button>
        </div>
      )}

      {/* ==================== PRO CODE EDITOR MODAL ==================== */}
      {editorState && (
        <div className="fixed inset-0 bg-slate-950/85 backdrop-blur-md z-50 flex items-center justify-center p-2 sm:p-4">
          <div
            className={`bg-slate-900 border border-slate-700/80 flex flex-col shadow-2xl overflow-hidden transition-all ${
              editorFullscreen ? 'w-full h-full rounded-xl' : 'w-full max-w-5xl h-[85vh] rounded-2xl'
            }`}
          >
            {/* Editor Header */}
            <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 bg-slate-950 border-b border-slate-800">
              <div className="flex items-center gap-2.5 min-w-0">
                <FileCode className="w-4 h-4 text-cyan-400 shrink-0" />
                <span className="font-mono text-xs sm:text-sm font-bold text-white truncate">{editorState.name}</span>
                {editorState.content !== editorState.originalContent && (
                  <span className="bg-amber-500/20 text-amber-300 border border-amber-500/30 text-[10px] font-bold px-2 py-0.5 rounded-full">
                    UNSAVED
                  </span>
                )}
                <span className="text-[11px] font-mono text-slate-500 hidden lg:inline truncate max-w-md">
                  {editorState.path}
                </span>
              </div>

              <div className="flex items-center gap-1.5">
                <button
                  onClick={() => setFindOpen((v) => !v)}
                  title="Find & Replace (Ctrl+F)"
                  className={`px-2.5 py-1.5 rounded-lg text-xs font-semibold border cursor-pointer flex items-center gap-1 ${
                    findOpen
                      ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40'
                      : 'bg-slate-800 text-slate-300 border-slate-700 hover:text-white'
                  }`}
                >
                  <Search className="w-3.5 h-3.5" /> Find
                </button>
                <button
                  onClick={() => setEditorWrap((v) => !v)}
                  title="Toggle Word Wrap"
                  className={`p-1.5 rounded-lg border cursor-pointer ${
                    editorWrap
                      ? 'bg-cyan-500/20 text-cyan-300 border-cyan-500/40'
                      : 'bg-slate-800 text-slate-400 border-slate-700 hover:text-white'
                  }`}
                >
                  <WrapText className="w-3.5 h-3.5" />
                </button>
                <div className="flex items-center bg-slate-800 border border-slate-700 rounded-lg text-[11px] font-mono">
                  <button
                    onClick={() => setEditorFontSize((s) => Math.max(10, s - 1))}
                    className="px-2 py-1 text-slate-300 hover:text-white cursor-pointer"
                    title="Decrease font size"
                  >
                    A-
                  </button>
                  <span className="px-1 text-slate-500">{editorFontSize}</span>
                  <button
                    onClick={() => setEditorFontSize((s) => Math.min(22, s + 1))}
                    className="px-2 py-1 text-slate-300 hover:text-white cursor-pointer"
                    title="Increase font size"
                  >
                    A+
                  </button>
                </div>
                <button
                  onClick={() => {
                    navigator.clipboard.writeText(editorState.content);
                    showToast('Copied file contents');
                  }}
                  title="Copy all"
                  className="p-1.5 rounded-lg bg-slate-800 border border-slate-700 text-slate-300 hover:text-white cursor-pointer"
                >
                  <Copy className="w-3.5 h-3.5" />
                </button>
                <button
                  onClick={() => setEditorFullscreen((v) => !v)}
                  title="Toggle Fullscreen"
                  className="p-1.5 rounded-lg bg-slate-800 border border-slate-700 text-slate-300 hover:text-white cursor-pointer"
                >
                  {editorFullscreen ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
                </button>
                <button
                  onClick={closeEditor}
                  className="p-1.5 rounded-lg bg-slate-800 border border-slate-700 text-slate-400 hover:text-white cursor-pointer ml-1"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>

            {/* Find & Replace Sub-Bar */}
            {findOpen && (
              <div className="flex flex-wrap items-center gap-2 px-4 py-2 bg-slate-900 border-b border-slate-800 text-xs">
                <input
                  type="text"
                  value={findText}
                  onChange={(e) => setFindText(e.target.value)}
                  placeholder="Find..."
                  autoFocus
                  className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1 text-slate-100 font-mono outline-none focus:border-cyan-500 w-44"
                />
                <input
                  type="text"
                  value={replaceText}
                  onChange={(e) => setReplaceText(e.target.value)}
                  placeholder="Replace with..."
                  className="bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1 text-slate-100 font-mono outline-none focus:border-cyan-500 w-44"
                />
                <span className="text-slate-400 font-mono text-[11px]">
                  {findText ? `${findMatchesCount} match(es)` : ''}
                </span>
                <button
                  onClick={handleReplaceAll}
                  disabled={!findText || findMatchesCount === 0}
                  className="bg-cyan-500/20 hover:bg-cyan-500/30 disabled:opacity-40 text-cyan-300 font-bold px-3 py-1 rounded-lg border border-cyan-500/30 cursor-pointer"
                >
                  Replace All
                </button>
                <button onClick={() => setFindOpen(false)} className="ml-auto text-slate-500 hover:text-white cursor-pointer">
                  <X className="w-3.5 h-3.5" />
                </button>
              </div>
            )}

            {/* Code Editor Body with Synchronized Line Numbers */}
            <div className="flex-1 flex overflow-hidden bg-slate-950 relative">
              <div
                ref={editorGutterRef}
                style={{ fontSize: `${editorFontSize}px`, lineHeight: '1.55' }}
                className="w-12 sm:w-14 bg-slate-950 border-r border-slate-800/80 text-slate-600 font-mono text-right py-4 pr-3 select-none overflow-hidden shrink-0"
              >
                {Array.from({ length: editorLineCount }, (_, i) => (
                  <div key={i + 1} className={editorCursor.line === i + 1 ? 'text-cyan-400 font-bold' : ''}>
                    {i + 1}
                  </div>
                ))}
              </div>
              <textarea
                ref={editorTextRef}
                value={editorState.content}
                onChange={(e) => {
                  setEditorState({ ...editorState, content: e.target.value });
                  updateEditorCursor(e.target);
                }}
                onKeyDown={handleEditorKeyDown}
                onClick={(e) => updateEditorCursor(e.currentTarget)}
                onKeyUp={(e) => updateEditorCursor(e.currentTarget)}
                onScroll={(e) => {
                  if (editorGutterRef.current) {
                    editorGutterRef.current.scrollTop = e.currentTarget.scrollTop;
                  }
                }}
                spellCheck={false}
                style={{ fontSize: `${editorFontSize}px`, lineHeight: '1.55' }}
                className={`flex-1 bg-slate-950 text-emerald-300 font-mono p-4 outline-none resize-none overflow-auto select-text ${
                  editorWrap ? 'whitespace-pre-wrap' : 'whitespace-pre'
                }`}
              />
            </div>

            {/* Editor Status Bar + Save Controls */}
            <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-2.5 bg-slate-900 border-t border-slate-800">
              <div className="flex items-center gap-4 text-[11px] font-mono text-slate-400">
                <span>Ln {editorCursor.line}, Col {editorCursor.col}</span>
                <span>{editorLineCount} lines</span>
                <span>{formatBytes(new Blob([editorState.content]).size)}</span>
                {editorState.permissions && <span>Mode {editorState.permissions}</span>}
                <span className="hidden sm:inline text-slate-500">Ctrl+S to save</span>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={closeEditor}
                  className="bg-slate-800 hover:bg-slate-700 text-slate-300 font-semibold px-4 py-1.5 rounded-xl text-xs cursor-pointer"
                >
                  Close
                </button>
                <button
                  onClick={() => saveEditorFile(false)}
                  disabled={editorState.saving || editorState.content === editorState.originalContent}
                  className="bg-slate-800 hover:bg-slate-700 disabled:opacity-40 text-cyan-300 border border-cyan-500/30 font-bold px-4 py-1.5 rounded-xl text-xs flex items-center gap-1.5 cursor-pointer"
                >
                  <Save className="w-3.5 h-3.5" /> Save
                </button>
                <button
                  onClick={() => saveEditorFile(true)}
                  disabled={editorState.saving}
                  className="bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold px-4 py-1.5 rounded-xl text-xs flex items-center gap-1.5 cursor-pointer shadow-lg shadow-cyan-500/20"
                >
                  <Check className="w-3.5 h-3.5" /> {editorState.saving ? 'Saving...' : 'Save & Close'}
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* ==================== NEW FILE / FOLDER MODAL ==================== */}
      {newItemModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              const cleanName = newItemModal.name.trim();
              if (!cleanName) return;
              const target = `${currentPath || rootPath}/${cleanName}`;
              const ok = await fmPost({
                action: newItemModal.kind === 'folder' ? 'mkdir' : 'create',
                path: target,
                content: newItemModal.content,
              });
              if (ok) {
                setNewItemModal(null);
                refresh();
              }
            }}
            className="bg-slate-900 border border-slate-700 rounded-2xl w-full max-w-md p-6 space-y-4 shadow-2xl"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                {newItemModal.kind === 'folder' ? (
                  <FolderPlus className="w-4 h-4 text-amber-400" />
                ) : (
                  <FilePlus className="w-4 h-4 text-cyan-400" />
                )}
                <span>Create New {newItemModal.kind === 'folder' ? 'Folder' : 'File'}</span>
              </h3>
              <button type="button" onClick={() => setNewItemModal(null)} className="text-slate-400 hover:text-white cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>

            {newItemModal.kind === 'file' && (
              <div className="space-y-1.5">
                <label className="text-[11px] font-bold text-slate-400 uppercase tracking-wider">Quick Starter</label>
                <div className="flex flex-wrap gap-1.5">
                  {FILE_TEMPLATES.map((tpl) => (
                    <button
                      type="button"
                      key={tpl.label}
                      onClick={() => setNewItemModal({ ...newItemModal, name: tpl.name, content: tpl.content })}
                      className="text-[11px] bg-slate-950 hover:bg-slate-800 text-slate-300 hover:text-cyan-300 border border-slate-800 px-2.5 py-1 rounded-lg cursor-pointer"
                    >
                      {tpl.label}
                    </button>
                  ))}
                </div>
              </div>
            )}

            <div className="space-y-1.5">
              <label className="text-[11px] font-bold text-slate-400 uppercase tracking-wider">
                {newItemModal.kind === 'folder' ? 'Folder Name' : 'File Name'}
              </label>
              <input
                type="text"
                autoFocus
                required
                value={newItemModal.name}
                onChange={(e) => setNewItemModal({ ...newItemModal, name: e.target.value })}
                placeholder={newItemModal.kind === 'folder' ? 'e.g. assets or backup/2026' : 'e.g. info.php'}
                className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-500 rounded-xl px-3.5 py-2.5 text-xs font-mono text-white outline-none"
              />
              <p className="text-[10px] font-mono text-slate-500 truncate">
                In: {currentPath || documentRoot}
              </p>
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setNewItemModal(null)}
                className="bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold px-4 py-2 rounded-xl cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={busyAction || !newItemModal.name.trim()}
                className="bg-cyan-500 hover:bg-cyan-400 disabled:opacity-40 text-slate-950 text-xs font-bold px-4 py-2 rounded-xl cursor-pointer"
              >
                Create
              </button>
            </div>
          </form>
        </div>
      )}

      {/* ==================== RENAME MODAL ==================== */}
      {renameModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              const next = renameModal.newName.trim();
              if (!next || next === renameModal.file.name) {
                setRenameModal(null);
                return;
              }
              if (await fmPost({ action: 'rename', path: renameModal.file.path, new_name: next })) {
                setRenameModal(null);
                refresh();
              }
            }}
            className="bg-slate-900 border border-slate-700 rounded-2xl w-full max-w-md p-6 space-y-4 shadow-2xl"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Edit3 className="w-4 h-4 text-amber-400" />
                <span>Rename {renameModal.file.is_dir ? 'Folder' : 'File'}</span>
              </h3>
              <button type="button" onClick={() => setRenameModal(null)} className="text-slate-400 hover:text-white cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>

            <input
              type="text"
              autoFocus
              required
              value={renameModal.newName}
              onFocus={(e) => {
                const dotIdx = e.target.value.lastIndexOf('.');
                if (!renameModal.file.is_dir && dotIdx > 0) {
                  e.target.setSelectionRange(0, dotIdx);
                } else {
                  e.target.select();
                }
              }}
              onChange={(e) => setRenameModal({ ...renameModal, newName: e.target.value })}
              className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-500 rounded-xl px-3.5 py-2.5 text-xs font-mono text-white outline-none"
            />

            <div className="flex justify-end gap-2">
              <button
                type="button"
                onClick={() => setRenameModal(null)}
                className="bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold px-4 py-2 rounded-xl cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={busyAction || !renameModal.newName.trim()}
                className="bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-bold px-4 py-2 rounded-xl cursor-pointer"
              >
                Rename
              </button>
            </div>
          </form>
        </div>
      )}

      {/* ==================== VISUAL PERMISSIONS (CHMOD) CALCULATOR MODAL ==================== */}
      {chmodModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-2xl w-full max-w-md p-6 space-y-5 shadow-2xl">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Shield className="w-4 h-4 text-emerald-400" />
                <span>Change Permissions (Chmod)</span>
              </h3>
              <button onClick={() => setChmodModal(null)} className="text-slate-400 hover:text-white cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="text-xs font-mono text-slate-400 bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 truncate">
              {chmodModal.targets.length === 1
                ? chmodModal.targets[0].name
                : `${chmodModal.targets.length} selected items`}
            </div>

            {/* 3x3 Visual Permission Matrix */}
            <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden">
              <table className="w-full text-xs text-center">
                <thead className="bg-slate-900/80 text-slate-400 text-[10px] uppercase tracking-wider">
                  <tr>
                    <th className="py-2 px-3 text-left">Scope</th>
                    <th className="py-2 px-3">Read (4)</th>
                    <th className="py-2 px-3">Write (2)</th>
                    <th className="py-2 px-3">Exec (1)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {[
                    { label: 'Owner', r: 0o400, w: 0o200, x: 0o100 },
                    { label: 'Group', r: 0o040, w: 0o020, x: 0o010 },
                    { label: 'Public', r: 0o004, w: 0o002, x: 0o001 },
                  ].map((row) => (
                    <tr key={row.label}>
                      <td className="py-2.5 px-3 text-left font-bold text-slate-200">{row.label}</td>
                      {[row.r, row.w, row.x].map((bit) => (
                        <td key={bit} className="py-2.5 px-3">
                          <input
                            type="checkbox"
                            checked={hasPermBit(chmodModal.octal, bit)}
                            onChange={() => togglePermBit(bit)}
                            className="w-4 h-4 rounded accent-emerald-500 cursor-pointer"
                          />
                        </td>
                      ))}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Live Octal Input + Presets */}
            <div className="flex items-center justify-between gap-3">
              <div className="flex items-center gap-2">
                <input
                  type="text"
                  value={chmodModal.octal}
                  onChange={(e) => setChmodModal({ ...chmodModal, octal: e.target.value })}
                  className="w-24 bg-slate-950 border border-slate-700 focus:border-emerald-500 rounded-xl px-3 py-2 text-sm font-mono font-bold text-emerald-400 text-center outline-none"
                />
                <span className="font-mono text-xs text-slate-400">
                  {octalToSymbolic(chmodModal.octal)}
                </span>
              </div>
              <div className="flex items-center gap-1">
                {['0644', '0755', '0600', '0775'].map((preset) => (
                  <button
                    key={preset}
                    type="button"
                    onClick={() => setChmodModal({ ...chmodModal, octal: preset })}
                    className={`px-2 py-1 rounded-lg text-[11px] font-mono border cursor-pointer ${
                      chmodModal.octal === preset
                        ? 'bg-emerald-500/20 text-emerald-300 border-emerald-500/40'
                        : 'bg-slate-950 text-slate-400 border-slate-800 hover:text-white'
                    }`}
                  >
                    {preset}
                  </button>
                ))}
              </div>
            </div>

            {chmodModal.targets.some((t) => t.is_dir) && (
              <label className="flex items-center gap-2.5 text-xs text-slate-300 cursor-pointer">
                <input
                  type="checkbox"
                  checked={chmodModal.recursive}
                  onChange={(e) => setChmodModal({ ...chmodModal, recursive: e.target.checked })}
                  className="w-4 h-4 rounded accent-cyan-500 cursor-pointer"
                />
                <span>Apply recursively to all subfolders and files</span>
              </label>
            )}

            <div className="flex justify-end gap-2 pt-1">
              <button
                onClick={() => setChmodModal(null)}
                className="bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold px-4 py-2 rounded-xl cursor-pointer"
              >
                Cancel
              </button>
              <button
                disabled={busyAction}
                onClick={async () => {
                  const ok = await fmPost({
                    action: 'chmod',
                    paths: chmodModal.targets.map((t) => t.path),
                    permissions: chmodModal.octal,
                    recursive: chmodModal.recursive,
                  });
                  if (ok) {
                    setChmodModal(null);
                    refresh();
                  }
                }}
                className="bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-bold px-4 py-2 rounded-xl cursor-pointer"
              >
                Apply Permissions
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ==================== COMPRESS ARCHIVE MODAL ==================== */}
      {compressModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              const ok = await fmPost({
                action: 'compress',
                path: currentPath || rootPath,
                paths: compressModal.paths,
                archive_name: compressModal.archiveName,
                format: compressModal.format,
              });
              if (ok) {
                setCompressModal(null);
                setSelectedPaths(new Set());
                refresh();
              }
            }}
            className="bg-slate-900 border border-slate-700 rounded-2xl w-full max-w-md p-6 space-y-4 shadow-2xl"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Archive className="w-4 h-4 text-orange-400" />
                <span>Compress {compressModal.paths.length} Item(s)</span>
              </h3>
              <button type="button" onClick={() => setCompressModal(null)} className="text-slate-400 hover:text-white cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="space-y-2">
              <label className="text-[11px] font-bold text-slate-400 uppercase tracking-wider">Archive Name</label>
              <input
                type="text"
                autoFocus
                required
                value={compressModal.archiveName}
                onChange={(e) => setCompressModal({ ...compressModal, archiveName: e.target.value })}
                className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-500 rounded-xl px-3.5 py-2.5 text-xs font-mono text-white outline-none"
              />
            </div>

            <div className="space-y-2">
              <label className="text-[11px] font-bold text-slate-400 uppercase tracking-wider">Format</label>
              <div className="grid grid-cols-2 gap-2">
                {(['zip', 'tar.gz'] as const).map((fmt) => (
                  <button
                    key={fmt}
                    type="button"
                    onClick={() => setCompressModal({ ...compressModal, format: fmt })}
                    className={`py-2 rounded-xl text-xs font-mono font-bold border cursor-pointer ${
                      compressModal.format === fmt
                        ? 'bg-orange-500/20 text-orange-300 border-orange-500/50'
                        : 'bg-slate-950 text-slate-400 border-slate-800 hover:text-white'
                    }`}
                  >
                    .{fmt}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setCompressModal(null)}
                className="bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold px-4 py-2 rounded-xl cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={busyAction}
                className="bg-orange-500 hover:bg-orange-400 text-slate-950 text-xs font-bold px-4 py-2 rounded-xl cursor-pointer"
              >
                {busyAction ? 'Compressing...' : 'Create Archive'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* ==================== EXTRACT ARCHIVE MODAL ==================== */}
      {extractModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <form
            onSubmit={async (e) => {
              e.preventDefault();
              const ok = await fmPost({
                action: 'extract',
                path: extractModal.file.path,
                destination: extractModal.destination,
              });
              if (ok) {
                setExtractModal(null);
                refresh();
              }
            }}
            className="bg-slate-900 border border-slate-700 rounded-2xl w-full max-w-md p-6 space-y-4 shadow-2xl"
          >
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <PackageOpen className="w-4 h-4 text-emerald-400" />
                <span>Extract Archive</span>
              </h3>
              <button type="button" onClick={() => setExtractModal(null)} className="text-slate-400 hover:text-white cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="text-xs font-mono text-slate-300 bg-slate-950 border border-slate-800 rounded-xl px-3 py-2 truncate">
              Archive: {extractModal.file.name} ({formatBytes(extractModal.file.size)})
            </div>

            <div className="space-y-1.5">
              <label className="text-[11px] font-bold text-slate-400 uppercase tracking-wider">Destination Directory</label>
              <input
                type="text"
                value={extractModal.destination}
                onChange={(e) => setExtractModal({ ...extractModal, destination: e.target.value })}
                className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-500 rounded-xl px-3.5 py-2.5 text-xs font-mono text-white outline-none"
              />
            </div>

            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setExtractModal(null)}
                className="bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold px-4 py-2 rounded-xl cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={busyAction}
                className="bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-bold px-4 py-2 rounded-xl cursor-pointer"
              >
                {busyAction ? 'Extracting...' : 'Extract Here'}
              </button>
            </div>
          </form>
        </div>
      )}

      {/* ==================== IMAGE PREVIEW LIGHTBOX ==================== */}
      {previewModal && (
        <div
          onClick={() => {
            URL.revokeObjectURL(previewModal.blobUrl);
            setPreviewModal(null);
          }}
          className="fixed inset-0 bg-slate-950/90 backdrop-blur-md z-50 flex items-center justify-center p-4"
        >
          <div
            onClick={(e) => e.stopPropagation()}
            className="bg-slate-900 border border-slate-700 rounded-2xl max-w-4xl w-full overflow-hidden shadow-2xl flex flex-col max-h-[90vh]"
          >
            <div className="flex items-center justify-between px-4 py-3 bg-slate-950 border-b border-slate-800">
              <div className="flex items-center gap-2 text-xs font-mono">
                <ImageIcon className="w-4 h-4 text-pink-400" />
                <span className="text-white font-bold">{previewModal.file.name}</span>
                <span className="text-slate-500">({formatBytes(previewModal.file.size)})</span>
              </div>
              <div className="flex items-center gap-2">
                <button
                  onClick={() => downloadFile(previewModal.file)}
                  className="bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-semibold px-3 py-1.5 rounded-lg flex items-center gap-1.5 cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" /> Download
                </button>
                <button
                  onClick={() => {
                    URL.revokeObjectURL(previewModal.blobUrl);
                    setPreviewModal(null);
                  }}
                  className="p-1.5 text-slate-400 hover:text-white cursor-pointer"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>
            <div className="flex-1 overflow-auto p-6 flex items-center justify-center bg-[radial-gradient(#1e293b_1px,transparent_1px)] [background-size:16px_16px]">
              <img
                src={previewModal.blobUrl}
                alt={previewModal.file.name}
                onClick={() => setPreviewModal({ ...previewModal, zoomed: !previewModal.zoomed })}
                className={`rounded-lg shadow-xl transition-transform cursor-zoom-in ${
                  previewModal.zoomed ? 'max-w-none scale-125 cursor-zoom-out' : 'max-h-[70vh] max-w-full object-contain'
                }`}
              />
            </div>
          </div>
        </div>
      )}

      {/* ==================== PROPERTIES INSPECTOR MODAL ==================== */}
      {propertiesModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-2xl w-full max-w-md p-6 space-y-4 shadow-2xl">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <Info className="w-4 h-4 text-cyan-400" />
                <span>Item Properties</span>
              </h3>
              <button onClick={() => setPropertiesModal(null)} className="text-slate-400 hover:text-white cursor-pointer">
                <X className="w-4 h-4" />
              </button>
            </div>

            {propertiesModal.loading || !propertiesModal.data ? (
              <div className="py-8 text-center text-xs font-mono text-slate-400">
                <RefreshCw className="w-5 h-5 animate-spin text-cyan-400 mx-auto mb-2" />
                Inspecting item...
              </div>
            ) : (
              <div className="space-y-2.5 text-xs font-mono">
                {[
                  { k: 'Name', v: propertiesModal.data.item.name },
                  { k: 'Relative Path', v: propertiesModal.data.relative_path },
                  { k: 'Full Path', v: propertiesModal.data.item.path },
                  { k: 'MIME Type', v: propertiesModal.data.mime_type },
                  {
                    k: 'Size',
                    v: propertiesModal.data.item.is_dir
                      ? `${formatBytes(propertiesModal.data.total_size || 0)} (${propertiesModal.data.file_count || 0} files, ${propertiesModal.data.dir_count || 0} folders)`
                      : `${formatBytes(propertiesModal.data.item.size)} (${propertiesModal.data.item.size.toLocaleString()} bytes)`,
                  },
                  {
                    k: 'Permissions',
                    v: `${propertiesModal.data.item.permissions} (${propertiesModal.data.mode_string})`,
                  },
                  { k: 'Modified', v: formatRelativeDate(propertiesModal.data.item.updated_at).full },
                ].map((row) => (
                  <div key={row.k} className="bg-slate-950 border border-slate-800 rounded-xl px-3 py-2">
                    <div className="text-[10px] text-slate-500 uppercase font-sans font-bold">{row.k}</div>
                    <div className="text-slate-200 break-all mt-0.5">{row.v}</div>
                  </div>
                ))}
              </div>
            )}

            <div className="flex justify-end">
              <button
                onClick={() => setPropertiesModal(null)}
                className="bg-slate-800 hover:bg-slate-700 text-slate-200 text-xs font-bold px-4 py-2 rounded-xl cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ==================== DELETE CONFIRMATION MODAL ==================== */}
      {deleteModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-rose-500/40 rounded-2xl w-full max-w-md p-6 space-y-4 shadow-2xl">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-rose-500/15 border border-rose-500/30 flex items-center justify-center text-rose-400 shrink-0">
                <AlertTriangle className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-sm font-bold text-white">
                  Delete {deleteModal.length === 1 ? (deleteModal[0].is_dir ? 'Folder' : 'File') : `${deleteModal.length} Items`}?
                </h3>
                <p className="text-xs text-slate-400">This action permanently removes files from disk.</p>
              </div>
            </div>

            <div className="bg-slate-950 border border-slate-800 rounded-xl p-3 max-h-40 overflow-y-auto space-y-1 text-xs font-mono text-rose-300">
              {deleteModal.map((f) => (
                <div key={f.path} className="flex items-center gap-2 truncate">
                  {renderFileIcon(f, 'w-3.5 h-3.5')}
                  <span className="truncate">{f.name}</span>
                </div>
              ))}
            </div>

            <div className="flex justify-end gap-2">
              <button
                onClick={() => setDeleteModal(null)}
                className="bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold px-4 py-2 rounded-xl cursor-pointer"
              >
                Cancel
              </button>
              <button
                disabled={busyAction}
                onClick={async () => {
                  const ok =
                    deleteModal.length === 1
                      ? await fmPost({ action: 'delete', path: deleteModal[0].path })
                      : await fmPost({ action: 'bulk_delete', paths: deleteModal.map((f) => f.path) });
                  if (ok) {
                    setDeleteModal(null);
                    setSelectedPaths(new Set());
                    refresh();
                  }
                }}
                className="bg-rose-600 hover:bg-rose-500 text-white text-xs font-bold px-4 py-2 rounded-xl cursor-pointer shadow-lg shadow-rose-600/20"
              >
                {busyAction ? 'Deleting...' : 'Delete Permanently'}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* ==================== WORDPRESS CORE INSTALL CONFIRM MODAL ==================== */}
      {wpConfirmModal && (
        <div className="fixed inset-0 bg-slate-950/80 backdrop-blur-sm z-50 flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-emerald-500/40 rounded-2xl w-full max-w-md p-6 space-y-4 shadow-2xl">
            <h3 className="text-sm font-bold text-white flex items-center gap-2">
              <Sparkles className="w-4 h-4 text-emerald-400" />
              <span>Install Latest WordPress Core</span>
            </h3>
            <p className="text-xs text-slate-300 leading-relaxed">
              Downloads and extracts the official WordPress core into <code className="text-cyan-300">{documentRoot}</code>.
              Existing files like <code className="text-emerald-300">wp-config.php</code> are preserved.
            </p>
            <div className="flex justify-end gap-2">
              <button
                onClick={() => setWpConfirmModal(false)}
                className="bg-slate-800 hover:bg-slate-700 text-slate-300 text-xs font-semibold px-4 py-2 rounded-xl cursor-pointer"
              >
                Cancel
              </button>
              <button
                disabled={busyAction}
                onClick={async () => {
                  setWpConfirmModal(false);
                  showToast('Downloading WordPress core...');
                  if (await fmPost({ action: 'install_wordpress', path: '' })) {
                    loadDirectory('', true);
                  }
                }}
                className="bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-bold px-4 py-2 rounded-xl cursor-pointer"
              >
                Install Core
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
