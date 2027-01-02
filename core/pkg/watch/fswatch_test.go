package watch

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/fsnotify/fsnotify"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// waitTimeout only bounds how long a broken test waits; nothing passes by it.
const waitTimeout = 10 * time.Second

// recorder collects the path behind every signal a watcher makes, before the
// signals are coalesced. A test synchronizes on what the watcher has seen, and
// not on time.
type recorder struct {
	mu    sync.Mutex
	paths []string
	ping  chan struct{}
}

func newRecorder() *recorder { return &recorder{ping: make(chan struct{}, 1)} }

func (r *recorder) record(path string) {
	r.mu.Lock()
	r.paths = append(r.paths, path)
	r.mu.Unlock()
	select {
	case r.ping <- struct{}{}:
	default:
	}
}

func (r *recorder) has(match func(string) bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.paths {
		if match(p) {
			return true
		}
	}
	return false
}

func (r *recorder) all() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]string(nil), r.paths...)
}

// waitFor waits until a signal for a path that match accepts has been made.
func (r *recorder) waitFor(t *testing.T, what string, match func(string) bool) {
	t.Helper()
	deadline := time.After(waitTimeout)
	for !r.has(match) {
		select {
		case <-r.ping:
		case <-deadline:
			t.Fatalf("no signal for %s; signals so far: %v", what, r.all())
		}
	}
}

// mark returns a point in the signals made so far, for waitForAfter.
func (r *recorder) mark() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return len(r.paths)
}

// waitForAfter waits for a signal made after mark for a path match accepts, so
// that one an earlier step made for the same path does not stand for this one.
func (r *recorder) waitForAfter(t *testing.T, mark int, what string, match func(string) bool) {
	t.Helper()
	deadline := time.After(waitTimeout)
	for {
		r.mu.Lock()
		later := append([]string(nil), r.paths[mark:]...)
		r.mu.Unlock()
		for _, p := range later {
			if match(p) {
				return
			}
		}
		select {
		case <-r.ping:
		case <-deadline:
			t.Fatalf("no signal for %s after the change; signals since: %v", what, later)
		}
	}
}

// hasAfter reports whether a signal for a path match accepts was made after mark.
func (r *recorder) hasAfter(mark int, match func(string) bool) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for _, p := range r.paths[mark:] {
		if match(p) {
			return true
		}
	}
	return false
}

// retryUntilSignalled makes the change again until a signal follows it. It is
// for a change made a moment after another to a file that did not exist before:
// kqueue watches such a file itself only just after it appears, and a change in
// that instant is seen only by the scan the first change already asked for. A
// change made once the file is watched is always seen, which is what is shown.
func (r *recorder) retryUntilSignalled(t *testing.T, what string, change func(attempt int), match func(string) bool) {
	t.Helper()
	deadline := time.After(waitTimeout)
	for attempt := 1; ; attempt++ {
		mark := r.mark()
		change(attempt)
		retry := time.After(200 * time.Millisecond)
	wait:
		for !r.hasAfter(mark, match) {
			select {
			case <-r.ping:
			case <-retry:
				break wait
			case <-deadline:
				t.Fatalf("no signal for %s after %d attempts; signals so far: %v", what, attempt, r.all())
			}
		}
		if r.hasAfter(mark, match) {
			return
		}
	}
}

func is(path string) func(string) bool { return func(got string) bool { return got == path } }

func under(dir string) func(string) bool {
	return func(got string) bool { return got == dir || strings.HasPrefix(got, dir+string(filepath.Separator)) }
}

// startWatcher watches root with a recorder attached, until the test ends.
func startWatcher(t *testing.T, root string, opts FileWatcherOptions) (*FileWatcher, *recorder) {
	t.Helper()
	w, err := newFileWatcher(root, opts)
	require.NoError(t, err)
	rec := newRecorder()
	w.signalHook = rec.record
	ctx, cancel := context.WithCancel(context.Background())
	w.start(ctx)
	t.Cleanup(func() {
		cancel()
		// Bounded: a test that failed because the watcher is stuck runs this
		// too, and must end and report its own failure, not hang here.
		select {
		case <-w.done:
		case <-time.After(waitTimeout):
			t.Error("the watcher did not stop after its context was cancelled")
		}
	})
	return w, rec
}

// discardDeliveries reads and drops what the backend delivers to a watcher
// the test drives by hand, until the test ends. On Windows the backend runs Add
// and Remove on the goroutine that delivers events, and that goroutine waits
// until an event is read, so a test that calls them (directly, or through
// handle, settled or reconcile) after a change on disk would wait forever. pump
// does this in a running watcher; the test drives the events itself instead.
func discardDeliveries(t *testing.T, w *FileWatcher) {
	t.Helper()
	discarded := make(chan struct{})
	go func() {
		defer close(discarded)
		events, failures := w.fs.Events, w.fs.Errors
		for events != nil || failures != nil {
			select {
			case _, ok := <-events:
				if !ok {
					events = nil
				}
			case _, ok := <-failures:
				if !ok {
					failures = nil
				}
			}
		}
	}()
	t.Cleanup(func() {
		_ = w.fs.Close()
		<-discarded
	})
}

var sentinels atomic.Int64

// settle makes a manifest in dir that no test rule ignores and waits for its
// signal. Events are processed in the order the OS made them, so once this has
// signalled, anything made before it has been judged: a signal for it would
// already be recorded.
func settle(t *testing.T, rec *recorder, dir string) {
	t.Helper()
	path := filepath.Join(dir, fmt.Sprintf("zz-sentinel-%d.yaml", sentinels.Add(1)))
	write(t, path, "kind: Sentinel\n")
	rec.waitFor(t, "the sentinel "+path, is(path))
}

func write(t *testing.T, path, content string) {
	t.Helper()
	require.NoError(t, os.MkdirAll(filepath.Dir(path), 0o750))
	require.NoError(t, os.WriteFile(path, []byte(content), 0o600))
}

func TestFileWatcherSignalsForChangesToManifests(t *testing.T) {
	t.Parallel()

	t.Run("a file that is modified", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		file := filepath.Join(root, "app.yaml")
		write(t, file, "kind: Pod\n")
		_, rec := startWatcher(t, root, FileWatcherOptions{})

		write(t, file, "kind: Pod\nmetadata:\n  name: changed\n")
		rec.waitFor(t, file, is(file))
	})

	t.Run("a new yaml, yml and json file, whatever the case of the extension", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		_, rec := startWatcher(t, root, FileWatcherOptions{})

		for _, name := range []string{"a.yaml", "b.yml", "c.json", "D.YAML"} {
			path := filepath.Join(root, name)
			write(t, path, "{}\n")
			rec.waitFor(t, path, is(path))
		}
	})

	t.Run("a file that is deleted", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		file := filepath.Join(root, "gone.yaml")
		write(t, file, "kind: Pod\n")
		_, rec := startWatcher(t, root, FileWatcherOptions{})

		require.NoError(t, os.Remove(file))
		rec.waitFor(t, file, is(file))
	})

	t.Run("a file that is renamed, to another manifest name or away from one", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		from, to := filepath.Join(root, "from.yaml"), filepath.Join(root, "to.yaml")
		away, awayTo := filepath.Join(root, "away.yaml"), filepath.Join(root, "away.yaml.old")
		// Both exist when the watch starts, so both are watched from the start:
		// kqueue watches a file made later only just after it is made.
		write(t, from, "kind: Pod\n")
		write(t, away, "kind: Pod\n")
		_, rec := startWatcher(t, root, FileWatcherOptions{})

		// The kind and order of events differ between platforms: the rename is
		// seen at either name, and what matters is that the scan is asked for.
		require.NoError(t, os.Rename(from, to))
		rec.waitFor(t, "the rename", func(p string) bool { return p == from || p == to })

		// Away from a manifest name, to one a scan does not load: the old name is
		// what tells that a manifest is gone.
		require.NoError(t, os.Rename(away, awayTo))
		rec.waitFor(t, "the rename away from a manifest name", is(away))
	})

	t.Run("a file in a nested directory", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		file := filepath.Join(root, "a", "b", "c", "deep.yaml")
		write(t, file, "kind: Pod\n")
		_, rec := startWatcher(t, root, FileWatcherOptions{})

		write(t, file, "kind: Pod\nmetadata:\n  name: deep\n")
		rec.waitFor(t, file, is(file))
	})

	t.Run("Terraform and Helm files, in nested directories too", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		existing := []string{
			filepath.Join(root, "main.tf"),
			filepath.Join(root, "modules", "net", "main.tf"),
			filepath.Join(root, "envs", "prod", "prod.auto.tfvars"),
			filepath.Join(root, "chart", "templates", "_helpers.tpl"),
		}
		for _, path := range existing {
			write(t, path, "# v1")
		}
		_, rec := startWatcher(t, root, FileWatcherOptions{})

		for _, path := range existing {
			write(t, path, "# v2")
			rec.waitFor(t, path, is(path))
		}
		// a nested directory made after the watch started
		made := filepath.Join(root, "modules", "dns", "main.tf")
		rec.retryUntilSignalled(t, made, func(attempt int) { write(t, made, fmt.Sprintf("# %d", attempt)) }, is(made))
	})
}

func TestFileWatcherWatchesNewDirectories(t *testing.T) {
	t.Parallel()

	t.Run("a manifest created in a directory that did not exist", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		_, rec := startWatcher(t, root, FileWatcherOptions{})

		dir := filepath.Join(root, "new", "nested")
		first := filepath.Join(dir, "first.yaml")
		write(t, first, "kind: Pod\n") // the directories and the file, at once
		rec.waitFor(t, "the first manifest of the new directory", under(filepath.Join(root, "new")))

		// The directory stays watched: a later manifest in it is reported under
		// its own name, which only a registration made when it appeared allows.
		second := filepath.Join(dir, "second.yaml")
		write(t, second, "kind: Pod\n")
		rec.waitFor(t, second, is(second))
		deeper := filepath.Join(dir, "deeper", "third.yaml")
		write(t, deeper, "kind: Pod\n")
		rec.waitFor(t, deeper, under(filepath.Join(dir, "deeper")))
		// And the directory made under it is watched too, not only searched.
		fourth := filepath.Join(dir, "deeper", "fourth.yaml")
		mark := rec.mark()
		write(t, fourth, "kind: Pod\n")
		rec.waitForAfter(t, mark, fourth, is(fourth))
	})

	t.Run("a directory that is deleted", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		sub := filepath.Join(root, "sub")
		write(t, filepath.Join(sub, "x.yaml"), "kind: Pod\n")
		_, rec := startWatcher(t, root, FileWatcherOptions{})

		require.NoError(t, os.RemoveAll(sub))
		rec.waitFor(t, "the deleted directory", under(sub))

		// The watcher goes on, and a directory of the same name is watched anew.
		// A signal for the directory itself only says it was seen to be there;
		// that it is watched shows in a file made in it being reported by name.
		// Each attempt is a new file: those made before the watch was in place
		// are found by the search of the directory instead, and signal for it.
		write(t, filepath.Join(sub, "again.yaml"), "kind: Pod\n")
		rec.retryUntilSignalled(t, "a file made in the directory made again", func(attempt int) {
			write(t, filepath.Join(sub, fmt.Sprintf("next-%d.yaml", attempt)), "kind: Pod\n")
		}, func(p string) bool { return strings.HasPrefix(filepath.Base(p), "next-") })
	})

	t.Run("a directory that is renamed", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		before, after := filepath.Join(root, "before"), filepath.Join(root, "after")
		write(t, filepath.Join(before, "x.yaml"), "kind: Pod\n")
		_, rec := startWatcher(t, root, FileWatcherOptions{})

		require.NoError(t, os.Rename(before, after))
		rec.waitFor(t, "the renamed directory", under(after))

		// Watched under its new name, and not under the old one.
		later := filepath.Join(after, "later.yaml")
		write(t, later, "kind: Pod\n")
		rec.waitFor(t, later, is(later))
	})
}

func TestFileWatcherIgnoresWhatAScanDoesNotLoad(t *testing.T) {
	t.Parallel()

	t.Run("other extensions and editors' temporary files", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		_, rec := startWatcher(t, root, FileWatcherOptions{})

		ignored := []string{
			"notes.txt", "README.md", "script.sh",
			".app.yaml.swp", ".app.yaml.swx", // vim swap files
			"app.yaml~",            // backup
			"#app.yaml#",           // Emacs auto-save
			".#app.yaml",           // Emacs lock
			"app.yaml.tmp",         // temporary file
			"app.yaml.bak",         // backup
			"app.yaml___jb_tmp___", // JetBrains safe write
			"4913",                 // vim's check that a directory is writable
		}
		for _, name := range ignored {
			write(t, filepath.Join(root, name), "x")
		}
		settle(t, rec, root)

		for _, path := range rec.all() {
			assert.NotContains(t, ignored, filepath.Base(path), "a file a scan does not load signalled a change")
		}
	})

	t.Run("version control metadata", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		write(t, filepath.Join(root, ".git", "hooks", "pre.yaml"), "x")
		_, rec := startWatcher(t, root, FileWatcherOptions{})

		write(t, filepath.Join(root, ".git", "hooks", "pre.yaml"), "y")
		write(t, filepath.Join(root, ".git", "new.yaml"), "y")
		settle(t, rec, root)
		assert.False(t, rec.has(under(filepath.Join(root, ".git"))), "the .git directory was watched")
	})

	t.Run("a directory link, which is not followed, and cannot loop", func(t *testing.T) {
		t.Parallel()
		root := t.TempDir()
		if err := os.Symlink(root, filepath.Join(root, "loop")); err != nil {
			t.Skipf("cannot make symbolic links here: %v", err)
		}
		_, rec := startWatcher(t, root, FileWatcherOptions{}) // returns: no registration loops

		file := filepath.Join(root, "real.yaml")
		write(t, file, "kind: Pod\n")
		rec.waitFor(t, file, is(file))
		assert.False(t, rec.has(under(filepath.Join(root, "loop"))), "a path through the link signalled a change")
	})
}

func TestFileWatcherExclusions(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	exclude := func(path string, isDir bool) bool {
		base := filepath.Base(path)
		return (isDir && strings.HasPrefix(base, "vendor")) || (!isDir && base == "skip.yaml")
	}
	write(t, filepath.Join(root, "vendor", "pre.yaml"), "x") // there when the watch starts
	_, rec := startWatcher(t, root, FileWatcherOptions{Exclude: exclude})

	write(t, filepath.Join(root, "vendor", "pre.yaml"), "y")
	write(t, filepath.Join(root, "vendor", "new.yaml"), "y")
	write(t, filepath.Join(root, "vendor-late", "late.yaml"), "y") // made after it starts
	write(t, filepath.Join(root, "vendor-late", "more.yaml"), "y")
	write(t, filepath.Join(root, "skip.yaml"), "y")
	settle(t, rec, root)

	assert.False(t, rec.has(under(filepath.Join(root, "vendor"))), "an excluded directory was watched")
	assert.False(t, rec.has(under(filepath.Join(root, "vendor-late"))), "an excluded directory made later was watched")
	assert.False(t, rec.has(is(filepath.Join(root, "skip.yaml"))), "an excluded file signalled a change")
}

func TestFileWatcherOnASingleFile(t *testing.T) {
	t.Parallel()

	t.Run("signals for the file and not for its siblings", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		file := filepath.Join(dir, "app.yaml")
		write(t, file, "kind: Pod\n")
		w, rec := startWatcher(t, file, FileWatcherOptions{})
		assert.Equal(t, file, w.file)

		other := filepath.Join(dir, "other.yaml")
		write(t, other, "kind: Pod\n")
		write(t, filepath.Join(dir, "sub", "deep.yaml"), "kind: Pod\n")
		write(t, file, "kind: Pod\nmetadata:\n  name: changed\n")
		rec.waitFor(t, file, is(file))
		assert.False(t, rec.has(is(other)), "a sibling signalled a change")
		assert.False(t, rec.has(under(filepath.Join(dir, "sub"))), "a subdirectory was watched")
	})

	t.Run("a file replaced by writing another and renaming it over it", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		file := filepath.Join(dir, "app.yaml")
		write(t, file, "kind: Pod\n")
		_, rec := startWatcher(t, file, FileWatcherOptions{})

		replace := func(name string) {
			tmp := filepath.Join(dir, ".app.yaml."+name)
			write(t, tmp, "kind: Pod\nmetadata:\n  name: "+name+"\n")
			require.NoError(t, os.Rename(tmp, file))
		}
		replace("first")
		rec.waitFor(t, file, is(file))
		// kqueue is still putting a watch on the replacement when the first signal
		// is made, and a second replacement in that instant is lost to it. People
		// and tools save tens of milliseconds apart at the least (none was lost in
		// 1500 tries at 20 ms), so the next one is made after that, not at once.
		<-time.After(50 * time.Millisecond)

		// Later replacements are seen as well: a watch on the file itself would
		// have stayed with the first one's inode.
		rec.retryUntilSignalled(t, "a later replacement", func(attempt int) { replace(fmt.Sprintf("again-%d", attempt)) }, is(file))
	})

	t.Run("a file renamed away, and made again", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		file := filepath.Join(dir, "app.yaml")
		write(t, file, "kind: Pod\n")
		_, rec := startWatcher(t, file, FileWatcherOptions{})

		require.NoError(t, os.Rename(file, file+".moved"))
		rec.waitFor(t, "the file renamed away", is(file))

		mark := rec.mark()
		write(t, file, "kind: Pod\n") // it is back, under its name
		rec.waitForAfter(t, mark, "the file made again", is(file))
	})

	t.Run("a file that is deleted", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		file := filepath.Join(dir, "app.yaml")
		write(t, file, "kind: Pod\n")
		_, rec := startWatcher(t, file, FileWatcherOptions{})

		require.NoError(t, os.Remove(file))
		rec.waitFor(t, "the deletion", is(file))
	})

	t.Run("an extension that is not a manifest's is accepted for a file that was asked for", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		file := filepath.Join(dir, "deploy.txt")
		write(t, file, "kind: Pod\n")
		_, rec := startWatcher(t, file, FileWatcherOptions{})

		write(t, file, "kind: Pod\nmetadata:\n  name: x\n")
		rec.waitFor(t, file, is(file))
	})
}

// The watcher registers new directories (fsnotify Add and Remove) from the
// goroutine that reads fsnotify's Events. On Windows Add and Remove wait for
// fsnotify's reader thread, which blocks delivering events once the Events
// buffer (50) is full, so a burst of events while a directory is registered
// must not leave each waiting on the other: Close would never return.
func TestFileWatcherSurvivesAnEventBurstWhileRegisteringDirectories(t *testing.T) {
	testFileWatcherEventBurst(t, false)
}

// Close while a burst is still going must not hang either: the pump keeps
// draining fsnotify until the backend is closed, so a run that is in Add or
// Remove when the context is cancelled can still get out.
func TestFileWatcherClosesDuringAnEventBurst(t *testing.T) {
	testFileWatcherEventBurst(t, true)
}

func testFileWatcherEventBurst(t *testing.T, closeDuringBurst bool) {
	t.Helper()
	root := t.TempDir()
	w, err := newFileWatcher(root, FileWatcherOptions{})
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	late := filepath.Join(root, "late")
	adding := make(chan struct{})
	proceed := make(chan struct{})
	release := sync.OnceFunc(func() { close(proceed) })
	defer release()
	added := make(chan error, 1)
	addWatch := w.addWatch
	w.addWatch = func(path string) error {
		if path != late {
			return addWatch(path)
		}
		w.addWatch = addWatch // only hold the first registration of late
		close(adding)
		<-proceed
		err := addWatch(path)
		added <- err
		return err
	}

	w.start(ctx)
	require.NoError(t, os.Mkdir(late, 0o755))
	select {
	case <-adding:
	case <-time.After(waitTimeout):
		t.Fatal("the watcher did not try to register the new directory")
	}

	// Generate distinct events on the watched root while its run goroutine
	// cannot drain the queue. More than 50 must get through fsnotify's buffer
	// before we let the real Add proceed.
	const burstSize = 64
	paths := make([]string, burstSize)
	for i := range paths {
		paths[i] = filepath.Join(root, fmt.Sprintf("burst-%02d.yaml", i))
		require.NoError(t, os.WriteFile(paths[i], []byte("kind: Pod"), 0o600))
	}
	require.Eventually(t, func() bool {
		w.qmu.Lock()
		defer w.qmu.Unlock()
		return len(w.queue) >= burstSize
	}, waitTimeout, time.Millisecond, "the pump did not drain the burst while registration was pending")

	if closeDuringBurst {
		stop := make(chan struct{})
		writing := make(chan struct{})
		written := make(chan error, 1)
		go func() {
			for i := 0; ; i++ {
				select {
				case <-stop:
					written <- nil
					return
				default:
				}
				if err := os.WriteFile(paths[i%len(paths)], []byte("kind: Service"), 0o600); err != nil {
					written <- err
					return
				}
				if i == 0 {
					close(writing)
				}
			}
		}()
		defer func() {
			close(stop)
			require.NoError(t, <-written)
		}()
		select {
		case <-writing:
		case <-time.After(waitTimeout):
			t.Fatal("the burst writer did not resume")
		}

		// run is blocked in addWatch. Release it only after Close has
		// cancelled the watcher, while the burst writer is still running.
		cancelWatch := w.cancel
		w.cancel = sync.OnceFunc(func() {
			cancelWatch()
			release()
		})
	}

	closed := make(chan struct{})
	if !closeDuringBurst {
		release()
		select {
		case err := <-added:
			require.NoError(t, err)
		case <-time.After(waitTimeout):
			t.Fatal("registration did not finish after the burst")
		}
	}
	go func() {
		_ = w.Close()
		close(closed)
	}()
	select {
	case <-closed:
	case <-time.After(waitTimeout):
		t.Fatal("Close did not return after registration and the event burst")
	}
}

// pump outlives the watcher's context: when Close cancels it, run may still be
// in the backend's Add or Remove, which on Windows needs events drained to
// return. pump stops only once the backend is closed, which run does on its
// way out.
func TestFileWatcherPumpDrainsUntilTheBackendCloses(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	w, err := newFileWatcher(root, FileWatcherOptions{}) // only pump runs: the test drives it
	require.NoError(t, err)
	go w.pump()

	// events that arrive after the watcher's context ended are still drained
	write(t, filepath.Join(root, "a.yaml"), "kind: Pod")
	require.Eventually(t, func() bool {
		w.qmu.Lock()
		defer w.qmu.Unlock()
		return len(w.queue) > 0
	}, 5*time.Second, 10*time.Millisecond, "pump stopped draining the backend")
	select {
	case <-w.pumped:
		t.Fatal("pump stopped before the backend was closed")
	default:
	}

	require.NoError(t, w.fs.Close())
	select {
	case <-w.pumped:
	case <-time.After(5 * time.Second):
		t.Fatal("pump did not stop once the backend was closed")
	}
}

// The queue never blocks pump and never grows past maxQueued: beyond it events
// and errors are dropped and the overflow is recorded, while the close of a
// backend channel is always kept.
func TestFileWatcherQueueDropsPastItsCap(t *testing.T) {
	t.Parallel()
	w := &FileWatcher{maxQueued: 2, queued: make(chan struct{}, 1)}
	for i := 0; i < 5; i++ {
		w.enqueue(backendItem{event: fsnotify.Event{Name: fmt.Sprintf("f%d.yaml", i), Op: fsnotify.Write}})
	}
	w.enqueue(backendItem{err: errors.New("read failed")})
	w.enqueue(backendItem{closed: "event"})

	items, overflowed := w.takeQueue()
	assert.True(t, overflowed)
	require.Len(t, items, 3)
	assert.Equal(t, "f0.yaml", items[0].event.Name)
	assert.Equal(t, "f1.yaml", items[1].event.Name)
	assert.Equal(t, "event", items[2].closed, "the close of a channel is never dropped")

	items, overflowed = w.takeQueue()
	assert.Empty(t, items)
	assert.False(t, overflowed, "taking the queue clears the overflow")
}

// Dropped deliveries are handled like the backend's own overflow: what they
// would have shown is found by reconciling, and a change is signalled.
func TestFileWatcherReconcilesWhenTheQueueOverflowed(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	w, err := newFileWatcher(root, FileWatcherOptions{}) // no goroutine runs: the test drives it
	require.NoError(t, err)
	discardDeliveries(t, w)
	defer w.fs.Close()
	w.maxQueued = 1

	// a directory made while its events were dropped
	require.NoError(t, os.MkdirAll(filepath.Join(root, "late"), 0o750))
	w.enqueue(backendItem{event: fsnotify.Event{Name: filepath.Join(root, "a.txt"), Op: fsnotify.Write}})
	w.enqueue(backendItem{event: fsnotify.Event{Name: filepath.Join(root, "late"), Op: fsnotify.Create}})
	require.Empty(t, w.changes)

	require.NoError(t, w.drainQueue(context.Background()))
	assert.Len(t, w.changes, 1, "dropped deliveries signal a change")
	assert.Contains(t, w.dirs, filepath.Join(root, "late"), "a directory whose events were dropped is watched")
}

// For a single file, reconciling after dropped deliveries checks its directory:
// the directory's removal may have been dropped, and the backend's watch went
// with the directory.
func TestFileWatcherReconcilesASingleFilesDirectory(t *testing.T) {
	t.Parallel()

	t.Run("a directory that was replaced is watched again", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		file := filepath.Join(dir, "app.yaml")
		write(t, file, "kind: Pod\n")
		w, err := newFileWatcher(file, FileWatcherOptions{}) // no goroutine runs: the test drives it
		require.NoError(t, err)
		discardDeliveries(t, w)
		defer w.fs.Close()
		w.maxQueued = 0 // every delivery is dropped

		// The backend lost the directory's watch, and the removal that said so
		// was dropped.
		require.NoError(t, w.fs.Remove(w.dir))
		w.enqueue(backendItem{event: fsnotify.Event{Name: w.dir, Op: fsnotify.Remove}})

		require.NoError(t, w.drainQueue(context.Background()))
		assert.Contains(t, w.fs.WatchList(), w.dir, "the file's directory is no longer watched")
		assert.Len(t, w.changes, 1, "dropped deliveries signal a change")
	})

	t.Run("a directory that is gone ends the watch", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "parent")
		file := filepath.Join(dir, "app.yaml")
		write(t, file, "kind: Pod\n")
		w, err := newFileWatcher(file, FileWatcherOptions{})
		require.NoError(t, err)
		discardDeliveries(t, w)
		defer w.fs.Close()
		w.maxQueued = 0

		require.NoError(t, os.RemoveAll(dir))
		w.enqueue(backendItem{event: fsnotify.Event{Name: w.dir, Op: fsnotify.Remove}})

		err = w.drainQueue(context.Background())
		require.Error(t, err, "the watch carried on without its directory")
		assert.Contains(t, err.Error(), "removed or renamed")
		assert.Len(t, w.changes, 1, "the loss is signalled")
	})

	// On kqueue, Add lists the directory and fails with fs.ErrNotExist when an
	// entry of it goes between the listing and its stat. siblingGone fails the
	// way that does, failures times, and then adds for real.
	siblingGone := func(w *FileWatcher, failures int) *int {
		calls := 0
		w.addWatch = func(path string) error {
			calls++
			if calls <= failures {
				sibling := filepath.Join(path, "sibling.yaml")
				return fmt.Errorf("%q: %w", sibling, &fs.PathError{Op: "lstat", Path: sibling, Err: fs.ErrNotExist})
			}
			return w.fs.Add(path)
		}
		return &calls
	}

	t.Run("a sibling that goes while the directory is watched again does not end it", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		file := filepath.Join(dir, "app.yaml")
		write(t, file, "kind: Pod\n")
		w, err := newFileWatcher(file, FileWatcherOptions{})
		require.NoError(t, err)
		discardDeliveries(t, w)
		defer w.fs.Close()
		w.maxQueued = 0
		calls := siblingGone(w, 2)

		w.enqueue(backendItem{event: fsnotify.Event{Name: filepath.Join(dir, "sibling.yaml"), Op: fsnotify.Remove}})

		require.NoError(t, w.drainQueue(context.Background()), "the watch ended though its directory is there")
		assert.Equal(t, 3, *calls, "the Add is tried again while the directory is there")
		assert.Contains(t, w.fs.WatchList(), w.dir)
		assert.Len(t, w.changes, 1, "dropped deliveries signal a change")
	})

	t.Run("a directory that is there but cannot be watched again ends it with that failure", func(t *testing.T) {
		t.Parallel()
		dir := t.TempDir()
		file := filepath.Join(dir, "app.yaml")
		write(t, file, "kind: Pod\n")
		w, err := newFileWatcher(file, FileWatcherOptions{})
		require.NoError(t, err)
		discardDeliveries(t, w)
		defer w.fs.Close()
		w.maxQueued = 0
		calls := siblingGone(w, rewatchAttempts)

		w.enqueue(backendItem{event: fsnotify.Event{Name: filepath.Join(dir, "sibling.yaml"), Op: fsnotify.Remove}})

		err = w.drainQueue(context.Background())
		require.Error(t, err)
		assert.Equal(t, rewatchAttempts, *calls, "the attempts are bounded")
		assert.Contains(t, err.Error(), "could not be watched again")
		assert.NotContains(t, err.Error(), "removed or renamed", "the directory is still there")
		assert.Len(t, w.changes, 1)
	})
}

func TestFileWatcherRelevantFile(t *testing.T) {
	t.Parallel()
	w := &FileWatcher{opts: FileWatcherOptions{Exclude: func(path string, isDir bool) bool {
		return !isDir && filepath.Base(path) == "excluded.yaml"
	}}}
	tests := []struct {
		name string
		want bool
	}{
		{"deploy.yaml", true}, {"deploy.yml", true}, {"deploy.json", true},
		{"DEPLOY.YAML", true}, {"Deploy.Yml", true}, {"a.b.yaml", true},
		{".hidden.yaml", true}, // a hidden manifest is still one a scan loads
		{"kustomization.yaml", true},
		{"Kustomization", true}, // the extensionless name kustomize accepts
		// Terraform and Helm files a directory scan renders
		{"main.tf", true}, {"main.tofu", true}, {"terraform.tfvars", true}, {"prod.auto.tfvars", true},
		{"terraform.tfvars.json", true}, {"_helpers.tpl", true}, {"agent.yaml.tftpl", true},
		{"security.patch", true}, {"patch.diff", true},
		{"main.tf.bak", false}, {".terraform.lock.hcl", false},
		{"notes.txt", false}, {"deploy", false}, {"deploy.yaml.bak", false},
		{".deploy.yaml.swp", false}, {"deploy.yaml~", false}, {"#deploy.yaml#", false},
		{".#deploy.yaml", false}, // an Emacs lock file, named like the file it guards
		{"excluded.yaml", false},
	}
	for _, tt := range tests {
		assert.Equal(t, tt.want, w.relevantFile(filepath.Join("/tmp", "x", tt.name)), tt.name)
	}

	wWithDeps := &FileWatcher{opts: FileWatcherOptions{
		AcceptDependencies: func(string) bool { return true },
		Exclude: func(path string, isDir bool) bool {
			return !isDir && filepath.Base(path) == "excluded.yaml"
		},
	}}
	depTests := []struct {
		name string
		want bool
	}{
		{"deploy.yaml", true}, {"security.patch", true}, {"patch.diff", true},
		{"patch", true}, {"config.properties", true}, {"settings.ini", true},
		{"main.tf.bak", false}, {".deploy.yaml.swp", false}, {"deploy.yaml~", false},
		{"#deploy.yaml#", false}, {".#deploy.yaml", false},
		{"excluded.yaml", false},
	}
	for _, tt := range depTests {
		assert.Equal(t, tt.want, wWithDeps.relevantFile(filepath.Join("/tmp", "x", tt.name)), tt.name)
	}
}

// A dependency file is relevant only while the directory is a rendered-input
// directory: a kustomization that appears or is removed changes the answer
// without the watcher being made again.
func TestFileWatcherRelevantFileFollowsKustomization(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	dependency := filepath.Join(root, "settings.properties")
	write(t, dependency, "key=value\n")
	w := &FileWatcher{opts: FileWatcherOptions{
		AcceptDependencies: func(string) bool { return cautils.IsKustomizeDirectory(root) },
	}}

	assert.False(t, w.relevantFile(dependency), "without a kustomization the file is not one a scan reads")
	kustomization := filepath.Join(root, "kustomization.yaml")
	write(t, kustomization, "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\n")
	assert.True(t, w.relevantFile(dependency), "the kustomization makes it a dependency")
	require.NoError(t, os.Remove(kustomization))
	assert.False(t, w.relevantFile(dependency), "removing the kustomization makes it irrelevant again")
}

// Whether a directory is rendered input is found once for all its files when it
// is registered: a module can have thousands of them next to its configuration.
func TestFileWatcherClassifiesADirectoryOnce(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	for i := range 20 {
		write(t, filepath.Join(root, fmt.Sprintf("%d.conf", i)), "a=1")
		write(t, filepath.Join(root, "templates", fmt.Sprintf("%d.conf", i)), "a=1")
	}
	asked := map[string]int{}
	w, err := newFileWatcher(root, FileWatcherOptions{AcceptDependencies: func(path string) bool {
		asked[filepath.Dir(path)]++
		return true
	}})
	require.NoError(t, err)
	discardDeliveries(t, w)
	defer w.fs.Close()
	assert.Equal(t, map[string]int{w.root: 1, filepath.Join(w.root, "templates"): 1}, asked)
	assert.Len(t, w.depFiles, 40, "each file is still known as a dependency")

	// A change is judged by what the directory is at that time.
	require.NoError(t, w.handle(fsnotify.Event{Name: filepath.Join(w.root, "0.conf"), Op: fsnotify.Write}))
	assert.Equal(t, 2, asked[w.root])
	assert.Len(t, w.changes, 1)
}

func TestFileWatcherBurstsLeaveOneSignalAndNeverBlock(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	w, err := newFileWatcher(root, FileWatcherOptions{})
	require.NoError(t, err)
	discardDeliveries(t, w)
	defer w.fs.Close()

	// Nobody reads Changes, as when a scan is running. The watcher must not wait
	// for it, however many changes come.
	finished := make(chan struct{})
	go func() {
		defer close(finished)
		for i := 0; i < 1000; i++ {
			w.notify(filepath.Join(root, "x.yaml"))
		}
	}()
	select {
	case <-finished:
	case <-time.After(waitTimeout):
		t.Fatal("notify blocked on a reader that was not reading")
	}
	assert.Len(t, w.changes, 1, "a burst leaves exactly one signal")
	<-w.changes
	assert.Empty(t, w.changes)
}

func TestFileWatcherEventOverflowSignalsAndReconciles(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	w, err := newFileWatcher(root, FileWatcherOptions{}) // the test drives it
	require.NoError(t, err)
	discardDeliveries(t, w)
	defer w.fs.Close()

	// What was made while events were lost: a tree no event was seen for.
	write(t, filepath.Join(root, "late", "a.yaml"), "x")
	require.NoError(t, os.MkdirAll(filepath.Join(root, "late", "inner"), 0o750))
	// A registration that no longer matches what the backend watches.
	w.dirs[filepath.Join(root, "stale")] = struct{}{}
	require.Empty(t, w.changes)

	require.NoError(t, w.handleError(fsnotify.ErrEventOverflow))

	// required: the receive below would otherwise wait forever
	require.Len(t, w.changes, 1, "an overflow signals a change: events were lost")
	assert.Contains(t, w.dirs, filepath.Join(root, "late"))
	assert.Contains(t, w.dirs, filepath.Join(root, "late", "inner"), "a directory made while events were lost is watched")
	assert.NotContains(t, w.dirs, filepath.Join(root, "stale"), "a registration the backend does not have is dropped")

	// And it is not a loop: another overflow reconciles once more and signals once.
	<-w.changes
	require.NoError(t, w.handleError(fsnotify.ErrEventOverflow))
	assert.Len(t, w.changes, 1)
}

func TestFileWatcherOtherBackendErrors(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	var reported []error
	w, err := newFileWatcher(root, FileWatcherOptions{OnError: func(err error) { reported = append(reported, err) }})
	require.NoError(t, err)
	discardDeliveries(t, w)
	defer w.fs.Close()

	// An error that leaves the watch working is reported, and asks for a scan
	// in case something was missed.
	require.NoError(t, w.handleError(errors.New("read failed")))
	require.Len(t, reported, 1)
	assert.Len(t, w.changes, 1)

	// One from a resource limit does not: nothing can be relied on after it.
	err = w.handleError(syscall.ENOSPC)
	require.Error(t, err)
	assert.ErrorIs(t, err, syscall.ENOSPC)
	assert.Contains(t, err.Error(), "fs.inotify.max_user_watches")
}

func TestLimitErrorsSayWhatToDo(t *testing.T) {
	t.Parallel()
	assert.True(t, isLimit(syscall.ENOSPC))
	assert.True(t, isLimit(fmt.Errorf("wrapped: %w", syscall.EMFILE)))
	assert.True(t, isLimit(syscall.ENFILE))
	assert.False(t, isLimit(syscall.EACCES))
	assert.False(t, isLimit(os.ErrNotExist))

	assert.Contains(t, limitError("/x", syscall.ENOSPC).Error(), "fs.inotify.max_user_watches")
	assert.Contains(t, limitError("/x", syscall.EMFILE).Error(), "ulimit -n")
	assert.ErrorIs(t, limitError("/x", syscall.EMFILE), syscall.EMFILE)
	assert.NotContains(t, limitError("/x", syscall.EACCES).Error(), "limit")
}

func TestNewFileWatcherFailsForWhatItCannotWatch(t *testing.T) {
	t.Parallel()
	w, err := NewFileWatcher(context.Background(), filepath.Join(t.TempDir(), "does-not-exist"), FileWatcherOptions{})
	require.Error(t, err)
	assert.Nil(t, w, "a watcher was returned for a path that cannot be watched")
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestFileWatcherLifecycle(t *testing.T) {
	t.Parallel()

	// closed waits for the channel to be closed, and returns what it saw.
	closed := func(t *testing.T, w *FileWatcher) (signals int) {
		t.Helper()
		deadline := time.After(waitTimeout)
		for {
			select {
			case _, open := <-w.Changes():
				if !open {
					return signals
				}
				signals++
			case <-deadline:
				t.Fatal("the changes channel was not closed")
			}
		}
	}

	t.Run("cancelling the context stops it", func(t *testing.T) {
		t.Parallel()
		ctx, cancel := context.WithCancel(context.Background())
		w, err := NewFileWatcher(ctx, t.TempDir(), FileWatcherOptions{})
		require.NoError(t, err)
		assert.NoError(t, w.Err(), "a running watcher has no error")

		cancel()
		closed(t, w)
		<-w.done // the goroutine has ended
		assert.NoError(t, w.Err(), "stopping it is not an error")
		assert.NoError(t, w.Close(), "Close after the context is done")
	})

	t.Run("Close stops it, and can be called again", func(t *testing.T) {
		t.Parallel()
		w, err := NewFileWatcher(context.Background(), t.TempDir(), FileWatcherOptions{})
		require.NoError(t, err)

		require.NoError(t, w.Close())
		closed(t, w)
		assert.NoError(t, w.Close())
		assert.NoError(t, w.Err())
	})

	t.Run("a directory that is removed ends it with an error, after the last signal", func(t *testing.T) {
		t.Parallel()
		root := filepath.Join(t.TempDir(), "watched")
		require.NoError(t, os.Mkdir(root, 0o750))
		w, err := NewFileWatcher(context.Background(), root, FileWatcherOptions{})
		require.NoError(t, err)
		t.Cleanup(func() { _ = w.Close() })

		require.NoError(t, os.RemoveAll(root))
		assert.GreaterOrEqual(t, closed(t, w), 1, "the removal was not signalled before the channel closed")
		require.Error(t, w.Err())
		assert.Contains(t, w.Err().Error(), "removed or renamed")
	})

	t.Run("the directory of a watched file that is removed ends it with an error", func(t *testing.T) {
		t.Parallel()
		dir := filepath.Join(t.TempDir(), "parent")
		file := filepath.Join(dir, "app.yaml")
		write(t, file, "kind: Pod\n")
		w, err := NewFileWatcher(context.Background(), file, FileWatcherOptions{})
		require.NoError(t, err)
		t.Cleanup(func() { _ = w.Close() })

		require.NoError(t, os.RemoveAll(dir))
		closed(t, w)
		require.Error(t, w.Err())
	})
}

// A directory removed and made again before the removal is seen is watched
// again. A backend that tells paths apart by name (kqueue) sends the removal and
// nothing for the new directory, so without a look at what is there it would be
// left unwatched for good.
func TestFileWatcherWatchesADirectoryMadeAgainUnderTheSameName(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	write(t, filepath.Join(sub, "old.yaml"), "kind: Pod\n")
	w, err := newFileWatcher(root, FileWatcherOptions{}) // the test drives the events
	require.NoError(t, err)
	discardDeliveries(t, w)
	defer w.fs.Close()
	require.Contains(t, w.dirs, sub)

	require.NoError(t, os.RemoveAll(sub))
	write(t, filepath.Join(sub, "new", "inner.yaml"), "kind: Pod\n") // made again before anything was handled

	require.NoError(t, w.handle(fsnotify.Event{Name: sub, Op: fsnotify.Remove}))
	assert.Len(t, w.changes, 1, "the removal is signalled")
	assert.NotContains(t, w.dirs, sub, "the old registration is dropped")
	assert.Contains(t, w.pending, sub, "the directory that is there now is to be registered")

	require.NoError(t, w.settled())
	assert.Contains(t, w.dirs, sub, "a directory made again under its name is not watched")
	assert.Contains(t, w.dirs, filepath.Join(sub, "new"), "nor are the directories made in it")
	assert.Empty(t, w.pending)
}

// A directory that appears is not registered at the moment its event is handled,
// but once the backend has settled (see settleDelay), and it is then read, so
// that what was made in it meanwhile is found and signalled.
func TestFileWatcherRegistersANewDirectoryOnceItHasSettled(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	w, err := newFileWatcher(root, FileWatcherOptions{})
	require.NoError(t, err)
	discardDeliveries(t, w)
	defer w.fs.Close()

	dir := filepath.Join(root, "new")
	write(t, filepath.Join(dir, "inner", "made-meanwhile.yaml"), "kind: Pod\n")
	require.NoError(t, w.handle(fsnotify.Event{Name: dir, Op: fsnotify.Create}))

	assert.NotContains(t, w.dirs, dir, "registered at the moment of the event, which is what settleDelay is for")
	assert.Contains(t, w.pending, dir)
	assert.NotNil(t, w.settleC, "the settle timer is not running")
	assert.Empty(t, w.changes)

	require.NoError(t, w.settled())

	assert.Contains(t, w.dirs, dir)
	assert.Contains(t, w.dirs, filepath.Join(dir, "inner"), "a directory made in it is registered as well")
	assert.Empty(t, w.pending)
	assert.Len(t, w.changes, 1, "what was made while it was not watched is signalled")
}

// A registration that the backend has lost or degraded, and that it still lists
// or not, is made good: a directory that appears and is already registered is
// registered again from a clean state.
func TestFileWatcherMakesAGoodRegistrationOfADirectoryTheBackendLost(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	dir := filepath.Join(root, "sub")
	write(t, filepath.Join(dir, "a.yaml"), "kind: Pod\n")
	w, err := newFileWatcher(root, FileWatcherOptions{})
	require.NoError(t, err)
	discardDeliveries(t, w)
	defer w.fs.Close()
	require.Contains(t, w.dirs, dir)

	// The backend no longer watches it, while the watcher believes it does.
	require.NoError(t, w.fs.Remove(dir))
	require.NotContains(t, w.fs.WatchList(), dir)
	w.pending[dir] = struct{}{}

	require.NoError(t, w.settled())

	assert.Contains(t, w.fs.WatchList(), dir, "the directory was not watched again")
	assert.Contains(t, w.dirs, dir)
}

// A directory that is gone again by the time it has settled is not an error and
// is not watched, and a path that turned into a file is left alone.
func TestFileWatcherSettlingSkipsWhatIsNoLongerADirectory(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	w, err := newFileWatcher(root, FileWatcherOptions{})
	require.NoError(t, err)
	discardDeliveries(t, w)
	defer w.fs.Close()

	gone, file := filepath.Join(root, "gone"), filepath.Join(root, "now-a-file")
	write(t, file, "kind: Pod\n")
	w.pending[gone] = struct{}{}
	w.pending[file] = struct{}{}

	require.NoError(t, w.settled())
	assert.NotContains(t, w.dirs, gone)
	assert.NotContains(t, w.dirs, file)
	assert.Empty(t, w.changes)
}

// After an overflow every registration is made again, not only the ones the
// backend no longer lists: one it lists can have stopped reporting.
// An overflow loses events, and the ignore file's can be among them, so the
// directories it excludes now are dropped when the watch is reconciled, as they
// are on its own event, instead of being watched again.
func TestFileWatcherReconcileDropsWhatTheIgnoreFileNowExcludes(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	extra := filepath.Join(root, "extra")
	nested := filepath.Join(extra, "nested")
	write(t, filepath.Join(nested, "api.yaml"), "kind: Pod")
	var excluded atomic.Bool
	w, err := newFileWatcher(root, FileWatcherOptions{Exclude: func(path string, isDir bool) bool {
		return excluded.Load() && isDir && path == extra
	}})
	require.NoError(t, err)
	discardDeliveries(t, w)
	defer w.fs.Close()
	require.Contains(t, w.dirs, extra)

	excluded.Store(true)
	require.NoError(t, w.handleError(fsnotify.ErrEventOverflow))

	assert.NotContains(t, w.dirs, extra, "a directory the ignore file now excludes is watched again")
	assert.NotContains(t, w.dirs, nested)
	assert.NotContains(t, w.fs.WatchList(), extra)
	assert.Contains(t, w.dirs, root)
	assert.Len(t, w.changes, 1, "the overflow is still signalled")
}

func TestFileWatcherOverflowRefreshesEveryRegistration(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	dir := filepath.Join(root, "sub")
	write(t, filepath.Join(dir, "a.yaml"), "kind: Pod\n")
	w, err := newFileWatcher(root, FileWatcherOptions{})
	require.NoError(t, err)
	discardDeliveries(t, w)
	defer w.fs.Close()

	require.NoError(t, w.fs.Remove(dir)) // lost to the backend, still in the watcher's records
	w.dirs[dir] = struct{}{}

	require.NoError(t, w.handleError(fsnotify.ErrEventOverflow))

	assert.Contains(t, w.fs.WatchList(), dir)
	assert.Contains(t, w.dirs, dir)
}

// Err says why once Changes is closed, with no window in which it does not.
func TestFileWatcherErrIsSetBeforeChangesCloses(t *testing.T) {
	t.Parallel()
	for i := 0; i < 20; i++ {
		root := filepath.Join(t.TempDir(), "watched")
		require.NoError(t, os.Mkdir(root, 0o750))
		w, err := NewFileWatcher(context.Background(), root, FileWatcherOptions{})
		require.NoError(t, err)

		require.NoError(t, os.Remove(root))
		deadline := time.After(waitTimeout)
	closing:
		for {
			select {
			case _, open := <-w.Changes():
				if !open {
					break closing
				}
			case <-deadline:
				t.Fatal("the changes channel was not closed")
			}
		}
		require.Error(t, w.Err(), "the channel closed before the reason was set")
		_ = w.Close()
	}
}

// The scan reads its exclusions from the root's ignore file on every run, so an
// edit to it is a change, and a directory it no longer excludes is watched from
// then on.
func TestFileWatcherWatchesWhatTheIgnoreFileNoLongerExcludes(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	extra := filepath.Join(root, "extra")
	write(t, filepath.Join(extra, "api.yaml"), "kind: Pod\n")
	var excluded atomic.Bool
	excluded.Store(true)
	w, err := newFileWatcher(root, FileWatcherOptions{Exclude: func(path string, isDir bool) bool {
		return excluded.Load() && isDir && path == extra
	}})
	require.NoError(t, err)
	discardDeliveries(t, w)
	defer w.fs.Close()
	require.NotContains(t, w.dirs, extra)

	excluded.Store(false)
	ignoreFile := filepath.Join(root, cautils.IgnoreFileName)
	write(t, ignoreFile, "# nothing excluded\n")
	require.NoError(t, w.handle(fsnotify.Event{Name: ignoreFile, Op: fsnotify.Write}))

	assert.Contains(t, w.dirs, extra, "a directory the ignore file no longer excludes is not watched")
	assert.Len(t, w.changes, 1, "an edit to the ignore file is signalled")
}

func TestFileWatcherStopsWatchingWhatTheIgnoreFileNowExcludes(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	extra := filepath.Join(root, "extra")
	nested := filepath.Join(extra, "nested")
	kept := filepath.Join(root, "kept")
	write(t, filepath.Join(nested, "api.yaml"), "kind: Pod\n")
	write(t, filepath.Join(kept, "api.yaml"), "kind: Pod\n")
	var excluded atomic.Bool
	w, err := newFileWatcher(root, FileWatcherOptions{Exclude: func(path string, isDir bool) bool {
		return excluded.Load() && isDir && path == extra
	}})
	require.NoError(t, err)
	discardDeliveries(t, w)
	defer w.fs.Close()
	require.Contains(t, w.dirs, extra)
	require.Contains(t, w.dirs, nested)
	made := filepath.Join(extra, "made")
	w.pending[nested] = struct{}{}
	w.pending[made] = struct{}{}

	excluded.Store(true)
	ignoreFile := filepath.Join(root, cautils.IgnoreFileName)
	write(t, ignoreFile, "extra/\n")
	require.NoError(t, w.handle(fsnotify.Event{Name: ignoreFile, Op: fsnotify.Write}))

	assert.NotContains(t, w.dirs, extra, "a directory the ignore file now excludes is still watched")
	assert.NotContains(t, w.dirs, nested, "and so are the directories below it")
	assert.NotContains(t, w.pending, nested, "and one waiting to be registered")
	assert.NotContains(t, w.pending, made, "and one below it that was not registered yet")
	assert.Contains(t, w.dirs, root)
	assert.Contains(t, w.dirs, kept)
	assert.Len(t, w.changes, 1, "an edit to the ignore file is signalled")

	require.NoError(t, os.RemoveAll(extra))
	<-w.changes
	require.NoError(t, w.handle(fsnotify.Event{Name: extra, Op: fsnotify.Remove}))
	assert.Empty(t, w.changes, "removing an excluded directory is signalled")
}

// In a rendered root (a kustomization or Terraform directory), a file with any
// name can be one the render reads, but a directory isn't: a watched one reports
// what changes in it through its own watch, and .git and the directories the
// scan excludes hold nothing it reads. On Windows the root's watch reports a
// write to a directory whose entries change, such as .git on every commit.
func TestFileWatcherDependenciesAreFiles(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	extra := filepath.Join(root, "extra")
	git := filepath.Join(root, ".git")
	write(t, filepath.Join(extra, "api.yaml"), "kind: Pod")
	write(t, filepath.Join(git, "HEAD"), "ref: refs/heads/main")
	w, err := newFileWatcher(root, FileWatcherOptions{
		Exclude:            func(path string, isDir bool) bool { return isDir && path == extra }, // extra/
		AcceptDependencies: func(string) bool { return true },
	})
	require.NoError(t, err)
	discardDeliveries(t, w)
	defer w.fs.Close()
	require.NotContains(t, w.dirs, extra)

	require.NoError(t, w.handle(fsnotify.Event{Name: git, Op: fsnotify.Write}))
	assert.Empty(t, w.changes, "git updating .git is not an edit to the input")

	require.NoError(t, w.handle(fsnotify.Event{Name: extra, Op: fsnotify.Write}))
	assert.Empty(t, w.changes, "a change in an excluded directory is not an edit to the input")

	require.NoError(t, os.RemoveAll(extra))
	require.NoError(t, w.handle(fsnotify.Event{Name: extra, Op: fsnotify.Remove}))
	assert.Empty(t, w.changes, "removing an excluded directory is not an edit to the input")

	security := filepath.Join(root, "security")
	write(t, security, "readOnlyRootFilesystem: false")
	require.NoError(t, w.handle(fsnotify.Event{Name: security, Op: fsnotify.Write}))
	require.Len(t, w.changes, 1, "an edit to a dependency file is signalled")
	<-w.changes

	require.NoError(t, os.Remove(security))
	require.NoError(t, w.handle(fsnotify.Event{Name: security, Op: fsnotify.Remove}))
	assert.Len(t, w.changes, 1, "and so is its removal")
}

func TestFileWatcherSingleFileIgnoreChanges(t *testing.T) {
	t.Parallel()
	for _, op := range []fsnotify.Op{fsnotify.Create, fsnotify.Write, fsnotify.Remove, fsnotify.Rename} {
		t.Run(op.String(), func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			file := filepath.Join(root, "pod.yaml")
			write(t, file, "kind: Pod\n")
			w, err := newFileWatcher(file, FileWatcherOptions{})
			require.NoError(t, err)
			discardDeliveries(t, w)
			defer w.fs.Close()

			// Unrelated siblings must still be ignored in single-file mode.
			for _, name := range []string{"other.yaml", "other.ignore", filepath.Join("nested", cautils.IgnoreFileName)} {
				require.NoError(t, w.handle(fsnotify.Event{Name: filepath.Join(root, name), Op: op}))
				assert.Empty(t, w.changes)
			}
			ignoreFile := filepath.Join(root, cautils.IgnoreFileName)
			require.NoError(t, w.handle(fsnotify.Event{Name: ignoreFile, Op: fsnotify.Chmod}))
			assert.Empty(t, w.changes)
			require.NoError(t, w.handle(fsnotify.Event{Name: ignoreFile, Op: op}))
			assert.Len(t, w.changes, 1, "changing the scan's ignore file must trigger a rescan")
		})
	}
}

// The removal of a dependency file is signalled even when its path no longer
// says it was a file: it is named like a directory the scan excludes, or a
// directory of that name took its place before the removal was handled.
func TestFileWatcherSignalsRemovedDependencyFiles(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		before  bool // the file exists when the watch starts, rather than being written after
		replace bool // a directory of the same name is made before the removal is handled
	}{
		{name: "named like an excluded directory, seen when the watch started", before: true},
		{name: "named like an excluded directory, written while watching"},
		{name: "replaced by a directory before its removal is handled", before: true, replace: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			root := t.TempDir()
			dep := filepath.Join(root, "extra")
			if tc.before {
				write(t, dep, "readOnlyRootFilesystem: false")
			}
			w, err := newFileWatcher(root, FileWatcherOptions{
				Exclude:            func(path string, isDir bool) bool { return isDir && path == dep }, // extra/
				AcceptDependencies: func(string) bool { return true },
			})
			require.NoError(t, err)
			discardDeliveries(t, w)
			defer w.fs.Close()

			if !tc.before {
				write(t, dep, "readOnlyRootFilesystem: false")
				require.NoError(t, w.handle(fsnotify.Event{Name: dep, Op: fsnotify.Write}))
				require.Len(t, w.changes, 1, "an edit to the dependency file is signalled")
				<-w.changes
			}

			require.NoError(t, os.Remove(dep))
			if tc.replace {
				require.NoError(t, os.Mkdir(dep, 0o755))
			}
			require.NoError(t, w.handle(fsnotify.Event{Name: dep, Op: fsnotify.Remove}))
			require.Len(t, w.changes, 1, "the removal of a dependency file is signalled")
			<-w.changes

			// Once its removal is handled the path is forgotten: a directory under
			// the name, or the excluded one, is not a dependency.
			require.NoError(t, w.handle(fsnotify.Event{Name: dep, Op: fsnotify.Write}))
			assert.Empty(t, w.changes, "what is under the name now is not a dependency file")
		})
	}
}

// A dependency file that cannot be looked at, for a reason other than being
// gone, is still signalled, and stays remembered until it is known to be gone.
func TestFileWatcherKeepsADependencyThatCannotBeInspected(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	sub := filepath.Join(root, "sub")
	dep := filepath.Join(sub, "settings")
	write(t, dep, "key=value")
	w := &FileWatcher{root: root}
	require.True(t, w.mayBeDependency(dep))
	require.Contains(t, w.depFiles, dep)

	// sub becomes a file, so dep can't be inspected: not "does not exist" but
	// "not a directory" (except where the platform reports that as missing).
	require.NoError(t, os.RemoveAll(sub))
	write(t, sub, "now a file")
	if _, err := os.Lstat(dep); err == nil || errors.Is(err, fs.ErrNotExist) {
		t.Skipf("this platform reports %q as missing, not as uninspectable: %v", dep, err)
	}
	assert.True(t, w.mayBeDependency(dep), "a dependency that can't be inspected still counts")
	assert.Contains(t, w.depFiles, dep, "and stays remembered")

	require.NoError(t, os.Remove(sub))
	assert.True(t, w.mayBeDependency(dep), "its removal counts")
	assert.NotContains(t, w.depFiles, dep, "and once it is known to be gone it is forgotten")
}

func TestNewFileWatcherCancelsInitialRegistration(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{"a", "b", "c"} {
		require.NoError(t, os.Mkdir(filepath.Join(root, dir), 0o700))
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var visits []string
	watcher, err := NewFileWatcher(ctx, root, FileWatcherOptions{Exclude: func(path string, isDir bool) bool {
		if isDir {
			visits = append(visits, filepath.Base(path))
			cancel()
		}
		return false
	}})
	if watcher != nil {
		require.NoError(t, watcher.Close())
	}
	t.Logf("visits=%v canceled=%t watcher returned=%t", visits, errors.Is(err, context.Canceled), watcher != nil)
	assert.Equal(t, []string{"a"}, visits)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Nil(t, watcher)
}

func TestNewFileWatcherChecksCancellationAfterFileAccess(t *testing.T) {
	file := filepath.Join(t.TempDir(), "pod.yaml")
	require.NoError(t, os.WriteFile(file, []byte("kind: Pod"), 0o600))

	t.Run("canceled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		var backend *fsnotify.Watcher
		w, err := newFileWatcherWithAccess(ctx, file, FileWatcherOptions{}, func(w *FileWatcher) bool {
			backend = w.fs
			t.Cleanup(func() { _ = backend.Close() })
			readableChanged := w.refreshDirectFileAccess()
			cancel()
			return readableChanged
		})
		require.NotNil(t, backend)
		addErr := backend.Add(filepath.Dir(file))
		t.Logf("canceled=%t watcher returned=%t backend closed=%t", errors.Is(err, context.Canceled), w != nil, errors.Is(addErr, fsnotify.ErrClosed))
		assert.ErrorIs(t, err, context.Canceled)
		assert.Nil(t, w)
		assert.ErrorIs(t, addErr, fsnotify.ErrClosed)
	})

	t.Run("active", func(t *testing.T) {
		w, err := newFileWatcherContext(context.Background(), file, FileWatcherOptions{})
		require.NoError(t, err)
		t.Cleanup(func() { _ = w.fs.Close() })
		watched := w.fs.WatchList()
		t.Logf("file readable=%t watched directories=%d", w.fileReadable, len(watched))
		require.True(t, w.fileReadable)
		require.Equal(t, []string{filepath.Dir(file)}, watched)
	})
}

// A scan that writes to a file in the watched directory must not start the next
// scan, whatever the file is named.
func TestFileWatcherIgnoresOutput(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	outputs := []string{"watch.tftpl", "watch.yaml", "watch.json", "watch.tf", "watch.log"}
	isOutput := func(path string) bool { return slices.Contains(outputs, filepath.Base(path)) }
	_, rec := startWatcher(t, root, FileWatcherOptions{
		AcceptDependencies: func(string) bool { return true },
		IsOutput:           isOutput,
	})
	for _, name := range outputs {
		write(t, filepath.Join(root, name), "scan\n")
	}
	input := filepath.Join(root, "user.tftpl")
	write(t, input, "text")
	rec.waitFor(t, "the input written after the outputs", func(path string) bool { return path == input })
	assert.False(t, rec.has(isOutput), "%v", rec.all())
}

// A chart reads its whole directory, so its files signal by another way.
func TestFileWatcherIgnoresOutputAmongDependencies(t *testing.T) {
	t.Parallel()
	root := t.TempDir()
	rec := newRecorder()
	log := filepath.Join(root, "watch.log")
	write(t, log, "scan\n")
	w := &FileWatcher{root: root, changes: make(chan struct{}, 1), signalHook: rec.record,
		dependencyDirs: dependencyDirectories{root: {chart: true}}}
	require.NoError(t, w.handle(fsnotify.Event{Name: log, Op: fsnotify.Write}))
	assert.Equal(t, []string{log}, rec.all(), "a dependency signals")

	w.opts.IsOutput = func(path string) bool { return path == log }
	require.NoError(t, w.handle(fsnotify.Event{Name: log, Op: fsnotify.Write}))
	assert.Len(t, rec.all(), 1, "the output of the scan does not")
}
