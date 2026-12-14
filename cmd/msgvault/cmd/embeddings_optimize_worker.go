//go:build sqlite_vec

package cmd

import (
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
	"go.kenn.io/msgvault/internal/sqliteutil"
	"go.kenn.io/msgvault/internal/vector"
	"go.kenn.io/msgvault/internal/vector/sqlitevec"
)

var embeddingsOptimizeWorkerCmd = &cobra.Command{
	Use:    embeddingsOptimizeWorkerName + " <vectors.db> <generation-id> <threads>",
	Args:   cobra.ExactArgs(3),
	Hidden: true,
	RunE: func(cmd *cobra.Command, args []string) error {
		generationID, err := strconv.ParseInt(args[1], 10, 64)
		if err != nil || generationID <= 0 {
			return fmt.Errorf("invalid accelerator generation %q", args[1])
		}
		threads, err := strconv.Atoi(args[2])
		if err != nil || threads <= 0 {
			return fmt.Errorf("invalid accelerator worker count %q", args[2])
		}
		if os.Getenv(optimizeWorkerKeyStdinEnv) == "1" {
			raw, err := io.ReadAll(io.LimitReader(cmd.InOrStdin(), 128))
			if err != nil {
				return fmt.Errorf("read accelerator worker encryption key: %w", err)
			}
			key, err := hex.DecodeString(strings.TrimSpace(string(raw)))
			if err != nil || len(key) != 32 {
				return fmt.Errorf("invalid accelerator worker encryption key")
			}
			sqliteutil.SetEncryptionKeyResolver(func(context.Context) ([]byte, error) {
				return key, nil
			})
			defer sqliteutil.SetEncryptionKeyResolver(nil)
		}
		// The parent owns cancellation by killing this disposable process.
		// Passing Cobra's canceled context into sqlite3 would call
		// sqlite3_interrupt while Vec1 is inside a native training loop.
		return sqlitevec.RunAcceleratorWorker(
			context.WithoutCancel(cmd.Context()), args[0], vector.GenerationID(generationID), threads,
		)
	},
}
