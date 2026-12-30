// Package dmlimits holds the group DM size cap. Every bound that depends on the
// size of a group derives from it, so raising the cap cannot leave a group too
// large to re-key, leave, delete or erase.
//
// It is a leaf and must stay one: dm imports dmblock, dmblock imports
// activepresence, and channels and users import dm, so no package among them
// can own the cap without an import cycle.
package dmlimits

// MaxGroupParticipants is the most people one group DM may hold, its creator
// included. The cap also bounds the key exchange a hostile creator can force.
const MaxGroupParticipants = 25
