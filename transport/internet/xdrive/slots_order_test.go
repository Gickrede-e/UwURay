package xdrive

import (
	"encoding/json"
	"io"
	"net/http"
	"path"
	"strings"
	"testing"
	"testing/synctest"
	"time"
)

type delayedSlotCreate struct {
	requests chan string
	release  chan struct{}
}

func (d delayedSlotCreate) RoundTrip(req *http.Request) (*http.Response, error) {
	defer req.Body.Close()
	var file driveFile
	if err := json.NewDecoder(req.Body).Decode(&file); err != nil {
		return nil, err
	}
	if req.Method == http.MethodPatch {
		file.ID = path.Base(req.URL.Path)
	}
	d.requests <- req.Method + " " + file.ID
	if req.Method == http.MethodPost && file.ID == "a" {
		select {
		case <-d.release:
		case <-req.Context().Done():
			return nil, req.Context().Err()
		}
	}
	body := strings.NewReader(`{"id":"` + file.ID + `"}`)
	return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(body)}, nil
}

func TestEarlyCreditWaitsOnlyForReusedSlot(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		drive := delayedSlotCreate{make(chan string, 3), make(chan struct{})}
		store := &driveStorage{driveShared: &driveShared{}}
		store.pools[mediaLane] = &connPool{lanes: make([]connLane, 1)}
		store.permits[metadataLane] = make(chan struct{}, 2)
		store.clients[metadataLane] = &http.Client{Transport: drive}
		store.oauth.Store(&driveToken{expires: time.Now().Add(time.Hour)})
		conn := baseConn(t.Context(), nil)
		writer := newSlotWriter(slotDirection{
			Conn: conn, store: store, table: slotTable{Slots: []string{"a", "b"}},
			params: params{segmentBytes: slotInlineLimit},
		}, make(chan []byte, 1))
		defer func() {
			conn.fail(nil)
			writer.Close()
		}()
		write := func() {
			t.Helper()
			if _, err := writer.writeUntil([]byte("x"), nil, conn.closing); err != nil {
				t.Fatal(err)
			}
		}
		expect := func(want string) {
			t.Helper()
			select {
			case got := <-drive.requests:
				if got != want {
					t.Fatalf("got %q, want %q", got, want)
				}
			case <-time.After(time.Second):
				t.Fatalf("missing %q", want)
			}
		}

		write()
		expect("POST a")
		// The receiver can acknowledge the announcement before Drive stores frame zero.
		writer.acked.Store(0)
		write()
		expect("POST b")
		write()
		time.Sleep(3 * time.Millisecond) // Let the writer flush its 2 ms batch in virtual time.
		synctest.Wait()

		select {
		case got := <-drive.requests:
			t.Fatalf("%q started while POST a was pending", got)
		default:
		}
		close(drive.release)
		expect("PATCH a")
	})
}
