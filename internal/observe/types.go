// Package observe collects measurements separately from inventory.
package observe

import (
	"github.com/logic-joe-gmbh/inventory-collector/internal/fsaccess"
	"github.com/logic-joe-gmbh/inventory-collector/internal/identity"
	"github.com/logic-joe-gmbh/inventory-collector/internal/readers/contract"
)

// Location uses fresh process and namespace evidence. Slot is identity.Host, a verified
// container key or "" (unknown). Start is stat field 22 in ticks, Network
// an opaque local network namespace ID (0 means unproven). Never serialize.
type Location struct {
	Slot     identity.SlotKey `json:"-"`
	Start    uint64           `json:"-"`
	Network  uint64           `json:"-"`
	Departed bool             `json:"-"` // confirmed exit, never an identity gap
}

// Search is used for one host Run only. Bind its Processes, Resources and
// Ports methods as contract.Reader. Confirm([]readers.Target) Values accepts
// only final registry outcomes. Lookup must be safe for concurrent calls.
// Starts lists all foreign init PIDs, including unknown and deselected ones,
// to detect shared networks. Also pass the verified subset in Place.NetworkPIDs.
// Incomplete means the foreign init list is not exhaustive. Fail closed then.
type Search struct {
	Policy     fsaccess.Policy    `json:"-"`
	Lookup     func(int) Location `json:"-"`
	Starts     []int              `json:"-"`
	Incomplete bool               `json:"-"`
	Containers bool               `json:"-"`
	out        Values
	results    [3]contract.Result
}

// Values is embedded in the observation envelope. A pointer distinguishes
// a measured empty list from an unavailable or disabled measurement.
type Values struct {
	Processes *Processes `json:"processes,omitempty"`
	Resources *Resources `json:"resources,omitempty"`
	Ports     *[]Port    `json:"ports,omitempty"`
}

type Processes struct {
	Groups        []Group `json:"groups"`
	KernelThreads int     `json:"kernel_threads"`
}

type Group struct {
	Name        string            `json:"name,omitempty"`
	Key         identity.LocalKey `json:"key,omitempty"`
	Owner       string            `json:"owner"`
	Slot        identity.SlotKey  `json:"slot_key,omitempty"`
	Count       int               `json:"count"`
	RSS         uint64            `json:"rss_bytes"`
	CPU         float64           `json:"cpu_seconds"`
	OldestStart string            `json:"oldest_start"`
}

type Port struct {
	Protocol string           `json:"protocol"`
	Port     uint16           `json:"port"`
	Binding  string           `json:"binding"`
	Owner    string           `json:"owner"`
	Slot     identity.SlotKey `json:"slot_key,omitempty"`
}

type Resources struct {
	RAM         uint64       `json:"ram_bytes"`
	RAMFree     uint64       `json:"ram_free_bytes"`
	Swap        uint64       `json:"swap_bytes"`
	SwapFree    uint64       `json:"swap_free_bytes"`
	Load        [3]float64   `json:"load"`
	Cores       int          `json:"cpu_cores"`
	Filesystems []Filesystem `json:"filesystems"`
	Slots       []Memory     `json:"slots"`
}

type Filesystem struct {
	Key        identity.LocalKey `json:"key,omitempty"`
	Mount      string            `json:"mount,omitempty"`
	Type       string            `json:"type"`
	Size       uint64            `json:"size_bytes"`
	Free       uint64            `json:"free_bytes"`
	Used       uint64            `json:"used_bytes"`
	UsedInodes uint64            `json:"used_inodes"`
}

type Memory struct {
	Slot  identity.SlotKey `json:"slot_key"`
	Bytes uint64           `json:"memory_bytes"`
}
