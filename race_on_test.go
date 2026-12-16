//go:build race

package core

// slowdown scales the timing limits of tests: the race detector makes code several times slower, and a shared CI runner more so.
const slowdown = 5
