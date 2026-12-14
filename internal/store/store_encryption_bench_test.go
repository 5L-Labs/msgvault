package store_test

import (
	"context"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"go.kenn.io/msgvault/internal/encryption"
	"go.kenn.io/msgvault/internal/sqliteutil"
	"go.kenn.io/msgvault/internal/store"
)

func openBenchStore(b *testing.B, encrypted bool) *store.Store {
	b.Helper()
	if encrypted {
		key, err := encryption.GenerateKey()
		require.NoError(b, err)
		sqliteutil.SetEncryptionKeyResolver(func(context.Context) ([]byte, error) { return key, nil })
		b.Cleanup(func() { sqliteutil.SetEncryptionKeyResolver(nil) })
	} else {
		sqliteutil.SetEncryptionKeyResolver(nil)
	}

	st, err := store.OpenContext(b.Context(), filepath.Join(b.TempDir(), "bench.db"))
	require.NoError(b, err)
	require.NoError(b, st.InitSchemaContext(b.Context()))
	b.Cleanup(func() { _ = st.Close() })
	return st
}

func seedBenchMessages(b *testing.B, st *store.Store, n int) {
	b.Helper()
	src, err := st.GetOrCreateSourceContext(b.Context(), "gmail", "bench@example.com")
	require.NoError(b, err)
	convID, err := st.EnsureConversation(b.Context(), src.ID, "conv-1", "Bench Thread")
	require.NoError(b, err)
	baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := range n {
		_, err := st.UpsertMessageContext(b.Context(), &store.Message{
			ConversationID:  convID,
			SourceID:        src.ID,
			SourceMessageID: fmt.Sprintf("msg-%d", i),
			MessageType:     "email",
			SentAt:          sql.NullTime{Time: baseTime.Add(time.Duration(i) * time.Hour), Valid: true},
			Subject:         sql.NullString{String: fmt.Sprintf("Benchmark subject %d with content", i), Valid: true},
			Snippet:         sql.NullString{String: fmt.Sprintf("Snippet for message %d with realistic content.", i), Valid: true},
			SizeEstimate:    int64(1000 + i%5000),
		})
		require.NoError(b, err)
	}
}

func BenchmarkStoreEncryption(b *testing.B) {
	for _, mode := range []struct {
		name      string
		encrypted bool
	}{
		{"Unencrypted", false},
		{"Encrypted", true},
	} {
		b.Run("Insert/"+mode.name, func(b *testing.B) {
			st := openBenchStore(b, mode.encrypted)
			src, err := st.GetOrCreateSourceContext(b.Context(), "gmail", "bench@example.com")
			require.NoError(b, err)
			convID, err := st.EnsureConversation(b.Context(), src.ID, "conv-1", "Bench Thread")
			require.NoError(b, err)
			baseTime := time.Date(2024, 1, 1, 0, 0, 0, 0, time.UTC)

			b.ReportAllocs()
			b.ResetTimer()
			for i := range b.N {
				_, err := st.UpsertMessageContext(b.Context(), &store.Message{
					ConversationID:  convID,
					SourceID:        src.ID,
					SourceMessageID: fmt.Sprintf("msg-%d", i),
					MessageType:     "email",
					SentAt:          sql.NullTime{Time: baseTime.Add(time.Duration(i) * time.Hour), Valid: true},
					Subject:         sql.NullString{String: fmt.Sprintf("Subject %d", i), Valid: true},
					Snippet:         sql.NullString{String: fmt.Sprintf("Snippet %d with realistic length.", i), Valid: true},
					SizeEstimate:    2500,
				})
				require.NoError(b, err)
			}
		})

		b.Run("QueryStats/"+mode.name, func(b *testing.B) {
			st := openBenchStore(b, mode.encrypted)
			seedBenchMessages(b, st, 1000)

			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				_, err := st.GetStatsContext(b.Context())
				require.NoError(b, err)
			}
		})

		b.Run("FTS5Search/"+mode.name, func(b *testing.B) {
			st := openBenchStore(b, mode.encrypted)
			if !st.FTS5Available() {
				b.Skip("FTS5 not available")
			}
			seedBenchMessages(b, st, 1000)
			_, err := st.BackfillFTSContext(b.Context(), nil)
			require.NoError(b, err)

			b.ReportAllocs()
			b.ResetTimer()
			for range b.N {
				rows, err := st.DB().QueryContext(b.Context(), "SELECT rowid FROM messages_fts WHERE messages_fts MATCH 'benchmark'")
				require.NoError(b, err)
				for rows.Next() {
					var id int64
					require.NoError(b, rows.Scan(&id))
				}
				require.NoError(b, rows.Close())
			}
		})
	}
}
