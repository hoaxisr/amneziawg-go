package device

import (
	"sync"
	"testing"
	"time"
)

// TestTimerModDuringExpiry: Mod параллельно с истечением таймера. На нефикшенном
// коде (timer.duration=0 вне modifyingLock) -race ловит гонку записи duration.
func TestTimerModDuringExpiry(t *testing.T) {
	peer := &Peer{}
	timer := peer.NewTimer(func(_ *Peer, _ time.Duration) {})
	defer timer.Del()

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 2000; j++ {
				timer.Mod(time.Microsecond)
			}
		}()
	}
	wg.Wait()
}
