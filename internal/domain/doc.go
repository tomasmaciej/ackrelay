// Package domain defines the transport-independent contracts of AckRelay.
//
// Events describe business notifications, targets select recipient sessions,
// and delivery policies determine whether a publication is satisfied. The
// package also defines session, authentication and administration contracts.
// It does not own network connections or durable business state.
package domain
