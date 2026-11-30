/* The C ABI of the core of BlackBox.
 *
 * The header is the contract of the library for the consumers that do
 * not use the Rust API.  Every function that returns a pointer returns a
 * buffer that the caller releases with `bb_free` and whose length is
 * written into `out_len`.  A null pointer is a valid empty answer.
 *
 * Every answer of the library is a JSON document that says whether the
 * call worked:
 *
 *   {"ok":true, ...}                 the call worked
 *   {"ok":false,"code":"...","message":"..."}   the call did not work
 *
 * A caller never has to guess whether an empty answer is an empty
 * result or a failure.
 *
 * The names of the functions below are the names that the Rust crate
 * exports.  `scripts/check-abi.py` reads both sides and fails when
 * they drift apart, so a function that is added to one side and not to
 * the other is caught by the pipeline.
 */

#ifndef BLACKBOX_H
#define BLACKBOX_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Allocate a buffer of `len` bytes that can be given back to
 * `bb_free`.  The bytes are zeroed. */
uint8_t *bb_alloc(size_t len);

/* Release a buffer that was returned by this library.  A null pointer
 * is ignored.  A buffer that is released twice, or a pointer that does
 * not belong to this library, is undefined behaviour. */
void bb_free(uint8_t *pointer, size_t len);

/* Start an engine with the given JSON configuration.  Returns a
 * positive handle, or -1 when the engine refused the configuration.
 * The reason of the refusal is asked for with `bb_last_start_failure`. */
int64_t bb_engine_start(const uint8_t *config, size_t len);

/* The reason of the last start that failed.  The document is
 * {"ok":true,"failure":"the reason"} while the last start failed and
 * {"ok":true,"failure":null} when it worked.  The reason is the one of
 * the last refused start, not the one of a particular start: a caller
 * that starts engines from several threads asks for the reason of its
 * own refusal with `bb_engine_start_reasoned`. */
uint8_t *bb_last_start_failure(size_t *out_len);

/* Start an engine and carry the reason of a refusal with the refusal.
 * The document is {"ok":true,"handle":N} when the engine started and
 * {"ok":false,"code":"...","message":"..."} when it did not.  The handle
 * is written into `out_handle` as well: it is -1 when the engine was
 * refused.  The reason travels with the refusal, so a caller that
 * starts engines from several threads gets the reason of its own
 * refusal and not the reason of a refusal that happened in between. */
uint8_t *bb_engine_start_reasoned(
    const uint8_t *config,
    size_t len,
    int64_t *out_handle,
    size_t *out_len);

/* Stop an engine and release its resources.  An unknown handle is
 * ignored. */
void bb_engine_stop(int64_t handle);

/* Drive the engine manually, which is what the single threaded browser
 * build needs.  Returns 1 when the engine made progress, 0 when it did
 * not and -1 when the call failed. */
int32_t bb_tick(int64_t handle);

/* Search the index.  The document carries the hits of the search. */
uint8_t *bb_search(int64_t handle, const uint8_t *query, size_t len, size_t *out_len);

/* Add a torrent by magnet link.  The document carries the status of the
 * torrent. */
uint8_t *bb_add_torrent(int64_t handle, const uint8_t *magnet, size_t len, size_t *out_len);

/* List the known torrents.  The document carries the list. */
uint8_t *bb_list_torrents(int64_t handle, size_t *out_len);

/* The diagnostics of the running engine. */
uint8_t *bb_diagnostics(int64_t handle, size_t *out_len);

/* Pause a transfer.  The document carries the status of the torrent. */
uint8_t *bb_pause(int64_t handle, const uint8_t *id, size_t len, size_t *out_len);

/* Resume a transfer.  The document carries the status of the torrent. */
uint8_t *bb_resume(int64_t handle, const uint8_t *id, size_t len, size_t *out_len);

/* Cancel a transfer and wipe its blinded data.  The document carries the
 * status of the torrent. */
uint8_t *bb_cancel(int64_t handle, const uint8_t *id, size_t len, size_t *out_len);

/* Remove every blinded file of the engine and forget its transfers.
 * The document carries the number of the forgotten transfers. */
uint8_t *bb_wipe(int64_t handle, size_t *out_len);

/* Start the standard mode of the engine.
 *
 * The standard mode speaks the PUBLIC protocol of BitTorrent: the
 * trackers and the peers of a swarm see the address of the client and
 * the content of the swarm is public to everybody who knows its
 * identifier.  The caller has to show this to the user; the words of the
 * warning are asked for with `bb_standard_warning`.
 *
 * The configuration is a JSON document with the port on which the client
 * listens ("port") and whether the client shares the pieces that it has
 * ("seed").  The document of the answer carries the identifier of the
 * client, the port and the warning. */
uint8_t *bb_standard_start(
    int64_t handle,
    const uint8_t *config,
    size_t len,
    size_t *out_len);

/* Stop the standard mode of the engine.  Returns 1 when the mode was
 * running, 0 when it was not and -1 when the call failed. */
int32_t bb_standard_stop(int64_t handle);

/* Add a torrent of the standard mode by magnet link.  The document
 * carries the identifier of the content. */
uint8_t *bb_standard_add(
    int64_t handle,
    const uint8_t *magnet,
    size_t len,
    size_t *out_len);

/* Add a torrent of the standard mode by its document (the bytes of a
 * .torrent file).  The document carries the identifier of the content. */
uint8_t *bb_standard_add_file(
    int64_t handle,
    const uint8_t *document,
    size_t len,
    size_t *out_len);

/* List the torrents of the standard mode.  The document carries the list
 * and the progress of every torrent. */
uint8_t *bb_standard_list(int64_t handle, size_t *out_len);

/* Pause a torrent of the standard mode. */
uint8_t *bb_standard_pause(
    int64_t handle,
    const uint8_t *info_hash,
    size_t len,
    size_t *out_len);

/* Resume a torrent of the standard mode. */
uint8_t *bb_standard_resume(
    int64_t handle,
    const uint8_t *info_hash,
    size_t len,
    size_t *out_len);

/* Remove a torrent of the standard mode. */
uint8_t *bb_standard_remove(
    int64_t handle,
    const uint8_t *info_hash,
    size_t len,
    size_t *out_len);

/* The warning of the standard mode.  The document carries the words that
 * the interface has to show next to the standard mode: the standard
 * protocol of BitTorrent is not anonymous. */
uint8_t *bb_standard_warning(size_t *out_len);

/* Run the adversarial self test.  The document carries the report. */
uint8_t *bb_selftest(size_t *out_len);

/* The version of the core. */
uint8_t *bb_version(size_t *out_len);

#ifdef __cplusplus
}
#endif

#endif /* BLACKBOX_H */
