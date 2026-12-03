package spool

import (
	"fmt"
	 "os"
	"path/filepath"
	 "sync"
	 "time"
)
type SpoolManager struct {
	 directory string
	 maxSize   int64
	 mu        sync.Mutex
}
func NewSpoolManager(directory string, maxSize int64) (*SpoolManager, error) {
	 if err := os.MkdirAll(directory, 0755); err != nil {
		 return nil, fmt.Errorf("failed to create spool directory: %w", err)
	 }
	 return &SpoolManager{
		 directory: directory,
		 maxSize:   maxSize,
	 }, nil
}
func (s *SpoolManager) WriteEvent(data []byte) error {
	 s.mu.Lock()
	 defer s.mu.Unlock()
	 filename := filepath.Join(s.directory, fmt.Sprintf("event_%d.json", time.Now().UnixNano()))
	 return os.WriteFile(filename, data, 0644)
}
func (s *SpoolManager) Clear() error {
	 s.mu.Lock()
	 defer s.mu.Unlock()
	 files, err := os.ReadDir(s.directory)
	 if err != nil {
		 return err
	 }
	 for _, file := range files {
		 _ = os.Remove(filepath.Join(s.directory, file.Name()))
	 }
	 return nil
}