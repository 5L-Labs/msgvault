//go:build fts5 && sqlite_vec

package sqlitevec

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.kenn.io/msgvault/internal/sqliteutil"
	"go.kenn.io/msgvault/internal/store"
	"go.kenn.io/msgvault/internal/testutil"
	"go.kenn.io/msgvault/internal/vector"
)

func TestOpen_EncryptedVectorsAndFusedSearch(t *testing.T) {
	testutil.SkipIfPostgres(t, "SQLCipher vector backend test requires SQLite")
	req := require.New(t)
	ast := assert.New(t)

	key := bytes.Repeat([]byte{0x5A}, 32)
	sqliteutil.SetEncryptionKeyResolver(func(context.Context) ([]byte, error) {
		return key, nil
	})
	t.Cleanup(func() { sqliteutil.SetEncryptionKeyResolver(nil) })

	dir := t.TempDir()
	mainPath := filepath.Join(dir, "msgvault.db")
	vecPath := filepath.Join(dir, "vectors.db")

	mainDSN, _, err := sqliteutil.PrepareDSN(t.Context(), sqliteutil.AppendDSNParams(mainPath, "?_journal_mode=WAL"))
	req.NoError(err)
	mainDB, err := sql.Open(sqliteutil.DriverName(), mainDSN)
	req.NoError(err)
	t.Cleanup(func() { _ = mainDB.Close() })

	_, err = mainDB.ExecContext(t.Context(), `
CREATE TABLE messages (
    id INTEGER PRIMARY KEY,
    subject TEXT,
    list_id TEXT,
    message_type TEXT NOT NULL DEFAULT 'email',
    source_id INTEGER,
    conversation_id INTEGER,
    sender_id INTEGER,
    has_attachments INTEGER DEFAULT 0,
    size_estimate INTEGER,
    sent_at DATETIME,
    deleted_at DATETIME,
    deleted_from_source_at DATETIME,
    embed_gen INTEGER,
    embedding_revision INTEGER NOT NULL DEFAULT 0
);
CREATE VIRTUAL TABLE messages_fts USING fts5(subject, body, content='', contentless_delete=1);
CREATE TABLE message_labels (
    message_id INTEGER NOT NULL,
    label_id INTEGER NOT NULL,
    PRIMARY KEY (message_id, label_id)
);
CREATE TABLE message_recipients (
    id INTEGER PRIMARY KEY,
    message_id INTEGER NOT NULL,
    recipient_type TEXT NOT NULL,
    participant_id INTEGER NOT NULL,
    is_relayed BOOLEAN NOT NULL DEFAULT FALSE
);
INSERT INTO messages (id) VALUES (1), (2);
INSERT INTO messages_fts (rowid, subject, body) VALUES
    (1, 'lunch plans', 'lunch tomorrow'),
    (2, 'meeting notes', 'quarterly meeting agenda');
`)
	req.NoError(err)

	b, err := Open(t.Context(), Options{
		Path:      vecPath,
		MainPath:  mainPath,
		MainDB:    mainDB,
		Dimension: 768,
	})
	req.NoError(err)

	gid := seedAndEmbed(t, b, map[int64][]float32{
		1: unitVec(768, 0),
		2: unitVec(768, 1),
	})
	req.NoError(b.ActivateGeneration(t.Context(), gid, true))

	hits, _, err := b.FusedSearch(t.Context(), vector.FusedRequest{
		FTSTerms:   []string{"meeting"},
		QueryVec:   unitVec(768, 1),
		Generation: gid,
		KPerSignal: 10,
		Limit:      5,
		RRFK:       60,
	})
	req.NoError(err)
	req.NotEmpty(hits)
	ast.Equal(int64(2), hits[0].MessageID)
	req.NoError(b.Close())

	raw, err := os.ReadFile(vecPath)
	req.NoError(err)
	req.GreaterOrEqual(len(raw), 16)
	ast.NotEqual("SQLite format 3\x00", string(raw[:16]))

	sqliteutil.SetEncryptionKeyResolver(nil)
	_, err = Open(t.Context(), Options{Path: vecPath, Dimension: 768})
	req.Error(err)
}

func BenchmarkVectorRetrievalEncrypted(b *testing.B) {
	req := require.New(b)
	const messages, dimension = 100_000, 64

	key := bytes.Repeat([]byte{0x42}, 32)
	sqliteutil.SetEncryptionKeyResolver(func(context.Context) ([]byte, error) { return key, nil })
	b.Cleanup(func() { sqliteutil.SetEncryptionKeyResolver(nil) })

	root := b.TempDir()
	mainPath := filepath.Join(root, "main.db")
	st, err := store.OpenForTest(b.Context(), mainPath)
	req.NoError(err)
	b.Cleanup(func() { require.NoError(b, st.Close()) })
	req.NoError(st.InitSchemaContext(b.Context()))

	_, err = st.DB().ExecContext(b.Context(), `INSERT INTO sources (id, source_type, identifier)
		VALUES (1, 'gmail', 'archive@example.test'), (2, 'whatsapp', 'chat@example.test')`)
	req.NoError(err)
	_, err = st.DB().ExecContext(b.Context(), `INSERT INTO conversations (id, source_id, source_conversation_id, conversation_type)
		VALUES (1, 1, 'synthetic-thread', 'email'), (2, 2, 'synthetic-chat', 'chat')`)
	req.NoError(err)
	_, err = st.DB().ExecContext(b.Context(), fmt.Sprintf(`WITH RECURSIVE ids(id) AS (
		SELECT 1 UNION ALL SELECT id + 1 FROM ids WHERE id < %d
	) INSERT INTO messages (id, source_id, source_message_id, conversation_id, subject, message_type)
		SELECT id, CASE WHEN id <= 10000 THEN 2 ELSE 1 END, 'message-' || id,
		       CASE WHEN id <= 10000 THEN 2 ELSE 1 END, 'Synthetic correspondence',
		       CASE WHEN id <= 10000 THEN 'chat' ELSE 'email' END FROM ids`, messages))
	req.NoError(err)
	_, err = st.DB().ExecContext(b.Context(), `INSERT INTO messages_fts (rowid, subject, body)
		SELECT id, subject, 'project update ' || CASE WHEN id <= 20 THEN 'quartz' ELSE '' END FROM messages`)
	req.NoError(err)

	backend, err := Open(b.Context(), Options{
		Path: filepath.Join(root, "vectors.db"), MainPath: mainPath,
		MainDB: st.DB(), Dimension: dimension, AcceleratorMode: "exact",
	})
	req.NoError(err)
	b.Cleanup(func() { require.NoError(b, backend.Close()) })

	generation, err := backend.CreateGeneration(b.Context(), "synthetic", dimension, "")
	req.NoError(err)
	for start := 0; start < messages; start += 1000 {
		chunks := make([]vector.Chunk, 1000)
		for i := range chunks {
			id := int64(start + i + 1)
			values := make([]float32, dimension)
			if id <= 10000 {
				values[1], values[2] = 1, float32(id)/10000
			} else {
				values[0], values[1] = 1, float32(start+i)/messages
			}
			chunks[i] = vector.Chunk{MessageID: id, Vector: values}
		}
		req.NoError(backend.Upsert(b.Context(), generation, chunks))
	}
	req.NoError(backend.ActivateGeneration(b.Context(), generation, true))
	queryVec := unitVec(dimension, 0)

	b.Run("LoadVector", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			vec, err := backend.LoadVector(b.Context(), 5000)
			require.NoError(b, err)
			require.Len(b, vec, dimension)
		}
	})
	b.Run("HybridCommon", func(b *testing.B) {
		b.ReportAllocs()
		for b.Loop() {
			hits, _, err := backend.FusedSearch(b.Context(), vector.FusedRequest{
				Generation: generation, QueryVec: queryVec, FTSTerms: []string{"project"},
				KPerSignal: 100, Limit: 50, RRFK: 60,
			})
			require.NoError(b, err)
			require.Len(b, hits, 50)
		}
	})
}
