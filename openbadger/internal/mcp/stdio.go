package mcp

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
)

// ServeStdio serves newline-delimited JSON-RPC 2.0 MCP messages over r and w.
// It uses ReadBytes('\n') rather than bufio.Scanner so arbitrarily large
// requests and responses are handled without a 64KB limit.
func (s *Server) ServeStdio(ctx context.Context, r io.Reader, w io.Writer) error {
	reader := bufio.NewReader(r)
	var writeMu sync.Mutex

	writeLine := func(data []byte) error {
		var compact bytes.Buffer
		if err := compactJSON(&compact, data); err != nil {
			compact.Write(bytes.TrimSpace(data))
		}
		compact.WriteByte('\n')

		writeMu.Lock()
		defer writeMu.Unlock()
		_, err := w.Write(compact.Bytes())
		return err
	}

	for {
		if err := ctx.Err(); err != nil {
			return nil
		}

		line, readErr := reader.ReadBytes('\n')
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) > 0 {
			resp, hasResp, handleErr := s.HandleMessage(ctx, trimmed)
			if handleErr != nil {
				out, _ := marshalResponse(errorResponse(nil, ErrCodeInternalError, handleErr.Error()))
				if err := writeLine(out); err != nil {
					return err
				}
			} else if hasResp {
				if err := writeLine(resp); err != nil {
					return err
				}
			}
		}

		if readErr != nil {
			if errors.Is(readErr, io.EOF) {
				return nil
			}
			if ctx.Err() != nil {
				return nil
			}
			return readErr
		}
	}
}
