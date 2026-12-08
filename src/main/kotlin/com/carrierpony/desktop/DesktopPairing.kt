// DesktopPairing.kt
// CarrierPony Desktop. Pairing over the relay: publish an offer, accept someone else's, and
// finish offers of ours that were accepted while nobody was looking. Upstream this lives inside
// Android's AppModel, which is not vendored, so it is written again here against the same
// vendored pieces (Invite, PairingSupport, RelayClient, ContactStore) and the same rules:
//
//  - The accepter refuses a key that does not hash to the fingerprint the invite carried.
//  - The offerer refuses a responder key that does not hash to the fingerprint the relay names.
//  - An invite shown face to face (a QR on this screen, scanned by a phone) completes VERIFIED.
//    One that travelled over some other channel completes UNVERIFIED until the safety numbers
//    are compared.
//  - An offer is remembered until it completes, or until it is past its expiry plus the
//    PairingRetention grace window (an offer accepted while nobody was looking is still
//    collectable after expiry), and swept before every inbox refresh, so the first messages
//    from a new contact open on the pass that discovers them.
//  - The accepter also sends a pair-complete op; the offerer finishes from that if the relay
//    record is gone (ChatStore's decrypt-only bootstrap calls completeFromPeer).
//  - From 4.0: invites carry what the offerer's app supports (PairingCaps). A v6 identity
//    refuses to pair with an app that cannot hold it, before the relay is asked, so the invite's
//    one-time token is not used up. Every contact is told once what this app supports.
//  - A contact can also be added from their public key. They get a contact request and are
//    shown as waiting until their first envelope opens here. Requests from others are checked
//    by ChatStore against the key they carry, kept in ContactRequestStore, and accepted or
//    declined here.
//
// DRIFT WATCH: if AppModel's pairing section changes upstream, this file changes with it.

package com.carrierpony.desktop

import com.carrierpony.app.crypto.Fingerprint
import com.carrierpony.app.messaging.ChatStore
import com.carrierpony.app.messaging.Contact
import com.carrierpony.app.messaging.ContactRequest
import com.carrierpony.app.messaging.ContactRequestStore
import com.carrierpony.app.messaging.ContactStore
import com.carrierpony.app.messaging.TrustLevel
import com.carrierpony.app.pairing.Invite
import com.carrierpony.app.pairing.PairingCaps
import com.carrierpony.app.pairing.PairingRetention
import com.carrierpony.app.pairing.PairingSupport
import com.carrierpony.app.relay.RelayClient
import com.carrierpony.app.relay.RelayException
import com.carrierpony.core.CPContactKey
import com.carrierpony.core.CPKeyInfo
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.launch
import org.json.JSONArray
import org.json.JSONObject
import java.util.concurrent.ConcurrentHashMap

/** Pairing failures, with the same user-facing copy as the phones. */
sealed class PairingException(message: String) : Exception(message) {
    class MalformedInvite : PairingException("That doesn't look like a CarrierPony invite.")
    class KeyMismatch : PairingException("The key the relay returned doesn't match the invite. Pairing was refused to keep you safe.")
    class OwnInvite : PairingException("That is your own invite.")
    /** A v6 identity met an app from before 4.0, which cannot hold it as a contact. The window
     *  shows the translated pair_peer_needs_update for this one. */
    class PeerNeedsUpdate : PairingException("This contact is on an older CarrierPony. Ask them to update to version 4.0 or later, then pair again.")
}

/** What came of adding a contact from a public key (DesktopPairing.addContactByKey). The same
 *  outcomes as the phones' AddByKeyResult. */
sealed class AddByKeyResult {
    /** Added, and a contact request is on its way to them. */
    class Added(val contact: Contact) : AddByKeyResult()
    /** This person is already a contact; nothing changed. */
    class AlreadyContact(val contact: Contact) : AddByKeyResult()
    data object OwnKey : AddByKeyResult()
    data object SecretKey : AddByKeyResult()
    data object NotAKey : AddByKeyResult()
    data object Unsupported : AddByKeyResult()
    /** Nobody with this key has an account on the relay this app uses. */
    data object NotOnRelay : AddByKeyResult()
    /** The request could not be sent (offline, relay down). Nothing was added. */
    data object CouldNotSend : AddByKeyResult()
}

class DesktopPairing(
    private val identity: Fingerprint,
    private val armoredPublicKey: String,
    private val relay: RelayClient,
    private val contacts: ContactStore,
    private val store: () -> ChatStore,
    private val prefs: DesktopPrefs,
    private val profileName: () -> String?,
    private val sweepThrottleMillis: Long = 30_000,
    private val scope: CoroutineScope? = null,
    /** Requests from people who added this identity by its public key. Null in a stack that has
     *  nowhere to show them. */
    private val requests: ContactRequestStore? = null,
) {
    companion object {
        private fun pendingKey(fprHex: String) = "cp.pendinginvites.$fprHex"
        private fun awaitingKey(fprHex: String) = "cp.awaitingpeers.$fprHex"
        private fun capsToldKey(fprHex: String) = "cp.capsannounced.$fprHex." + PairingCaps.current.joinToString("+")

        /** Drop everything this class keeps in prefs for an account that is being removed. */
        fun forgetAccount(prefs: DesktopPrefs, fprHex: String) {
            prefs.putString(pendingKey(fprHex), null)
            prefs.putString(awaitingKey(fprHex), null)
            prefs.putString(capsToldKey(fprHex), null)
        }
    }

    /** An offer this identity published and has not yet collected the acceptance for.
     *  [relayGone]: the relay no longer knows the token, so it is not polled again, but it
     *  is kept for the grace window in case the responder's pair-complete op arrives. */
    data class Pending(
        val token: String,
        val name: String?,
        val expiresAt: Long?,
        val inPerson: Boolean,
        val createdAt: Long = System.currentTimeMillis() / 1000,
        val relayGone: Boolean = false,
    )

    private val lock = Any()
    private val completed = ConcurrentHashMap<String, Contact>()
    @Volatile private var lastSweep = 0L

    private val prefsKey = pendingKey(identity.hex)

    // Contacts added by accepting THEIR invite, or by their public key, whose side has not
    // confirmed yet (no envelope from them has opened here). The conversation says so instead
    // of implying the messages are being read. Fingerprint hex.
    private val _awaitingPeers = MutableStateFlow(loadSet(awaitingKey(identity.hex)))
    val awaitingPeers: StateFlow<Set<String>> = _awaitingPeers

    /** An envelope from [fingerprint] opened. Called under ChatStore's receive lock: keep it cheap. */
    fun peerSeen(fingerprint: Fingerprint) {
        if (fingerprint.hex in _awaitingPeers.value) setAwaiting(fingerprint.hex, false)
    }

    private fun setAwaiting(fingerprintHex: String, waiting: Boolean) = synchronized(lock) {
        val current = _awaitingPeers.value
        val next = if (waiting) current + fingerprintHex else current - fingerprintHex
        if (next != current) {
            _awaitingPeers.value = next
            saveSet(awaitingKey(identity.hex), next)
        }
    }

    private fun loadSet(key: String): Set<String> {
        val raw = prefs.getString(key) ?: return emptySet()
        return try {
            val arr = JSONArray(raw)
            (0 until arr.length()).mapNotNull { arr.opt(it) as? String }.toSet()
        } catch (e: Exception) {
            emptySet()
        }
    }

    private fun saveSet(key: String, values: Set<String>) {
        if (values.isEmpty()) { prefs.putString(key, null); return }
        val arr = JSONArray()
        for (v in values) arr.put(v)
        prefs.putString(key, arr.toString())
    }

    // Telling contacts what this app supports

    private val capsAnnouncing = java.util.concurrent.atomic.AtomicBoolean(false)

    /** Contacts paired before this build never heard what it supports: caps travel in invites
     *  and at pairing, and theirs came from an older app. So each contact is told once, in a
     *  silent control message an older app ignores. Runs with the inbox refresh, so only while
     *  online. A contact whose message could not be handed off is tried again on a later
     *  refresh. The prefs key includes the caps, so a build that supports more announces again. */
    suspend fun announceCapsIfNeeded() {
        val key = capsToldKey(identity.hex)
        val told = loadSet(key)
        val waiting = contacts.contacts.filter { it.fingerprint.hex !in told && it.fingerprint != com.carrierpony.app.DemoMode.fingerprint }
        if (waiting.isEmpty()) return
        if (!capsAnnouncing.compareAndSet(false, true)) return
        try {
            val nowTold = told.toMutableSet()
            for (contact in waiting) {
                if (store().sendCaps(to = contact)) nowTold.add(contact.fingerprint.hex)
            }
            if (nowTold.size != told.size) saveSet(key, nowTold)
        } finally {
            capsAnnouncing.set(false)
        }
    }

    fun pending(): List<Pending> = synchronized(lock) { loadPending() }

    /** Publish an offer and remember it. Returns the invite to show (as text, a link or a QR)
     *  and when the relay will forget it, in epoch seconds. */
    suspend fun createInvite(inPerson: Boolean = false): Pair<Invite, Long?> {
        val response = relay.pairOffer(pubkey = armoredPublicKey)
        val expiresAt = if (response.expiresIn > 0) System.currentTimeMillis() / 1000 + response.expiresIn else null
        val name = profileName()
        synchronized(lock) { savePending(loadPending() + Pending(response.token, name, expiresAt, inPerson, System.currentTimeMillis() / 1000)) }
        return Invite.create(token = response.token, fingerprint = identity, name = name) to expiresAt
    }

    /** Accept an invite someone sent. [trust] is VERIFIED only when it was read off their screen
     *  in person; a pasted invite stays UNVERIFIED. */
    suspend fun acceptInvite(text: String, trust: TrustLevel = TrustLevel.UNVERIFIED): Contact =
        acceptInvite(Invite.decode(text) ?: throw PairingException.MalformedInvite(), trust)

    suspend fun acceptInvite(invite: Invite, trust: TrustLevel = TrustLevel.UNVERIFIED): Contact {
        val invitedFpr = invite.fingerprint ?: throw PairingException.MalformedInvite()
        if (invitedFpr == identity) throw PairingException.OwnInvite()
        // Checked before the relay is asked, so the invite's one-time token is not used up and
        // still works once the other person has updated.
        if (!PairingCaps.canPair(identity, invitedFpr, invite.c)) throw PairingException.PeerNeedsUpdate()
        val response = relay.pairAccept(token = invite.t, pubkey = armoredPublicKey)
        if (response.offererFpr.uppercase() != invitedFpr.hex) throw PairingException.KeyMismatch()
        val contact = PairingSupport.consistentContact(invitedFpr.hex, response.offererPubkey, trust)
            ?: throw PairingException.KeyMismatch()
        // The invite says what the offerer's app supports; keep it with the contact.
        val named = contact.copy(name = invite.n, caps = invite.c)
        contacts.add(named)
        setAwaiting(named.fingerprint.hex, true)
        // Lets the offerer finish from its inbox if it misses the relay record; sent first so it
        // is processed before the profile and any message that follows.
        store().sendPairComplete(token = invite.t, to = named)
        store().sendCaps(to = named)
        store().sendProfile(name = profileName(), to = named)
        return named
    }

    /** Poll one offer of ours. The new contact once the peer has accepted, null while waiting. */
    suspend fun pollInvite(token: String): Contact? {
        completed[token]?.let { return it }
        val status = relay.pairStatus(token = token)
        if (status.state != "accepted") {
            if (status.state == "expired") forget(token)
            return null
        }
        val responderFpr = status.responderFpr ?: return null
        val responderPubkey = status.responderPubkey ?: return null
        return finish(token, responderFpr, responderPubkey)
    }

    /** Check every remembered offer. Wired into ChatStore's refresh, so it is throttled. */
    suspend fun sweep(force: Boolean = false) {
        val snapshot = synchronized(lock) {
            val list = loadPending()
            if (list.isEmpty()) return
            val now = System.currentTimeMillis()
            if (!force && now - lastSweep < sweepThrottleMillis) return
            lastSweep = now
            list
        }
        val nowSec = System.currentTimeMillis() / 1000
        for (p in snapshot) {
            if (PairingRetention.isStale(p.expiresAt, p.createdAt, nowSec)) { forget(p.token); continue }
            if (p.relayGone) continue
            try {
                pollInvite(p.token)
            } catch (e: PairingException.KeyMismatch) {
                forget(p.token)                                  // can never become valid
            } catch (e: RelayException) {
                if (e.status in 400..499) markRelayGone(p.token) // stop polling, keep for pair-complete
            } catch (e: Exception) {
                // offline or a 5xx: keep it for the next sweep
            }
        }
    }

    // Exactly once per token, so the on-screen poll and the background sweep cannot double-add.
    private suspend fun finish(token: String, responderFpr: String, responderPubkey: String): Contact {
        completed[token]?.let { return it }
        val inPerson = synchronized(lock) { loadPending().firstOrNull { it.token == token }?.inPerson ?: false }
        val trust = if (inPerson) TrustLevel.VERIFIED else TrustLevel.UNVERIFIED
        val contact = PairingSupport.consistentContact(responderFpr, responderPubkey, trust)
            ?: run { forget(token); throw PairingException.KeyMismatch() }
        completed[token] = contact
        contacts.add(contact)
        if (inPerson) contacts.markVerified(contact.fingerprint)
        forget(token)
        store().sendCaps(to = contact)
        store().sendProfile(name = profileName(), to = contact)
        return contact
    }

    // Adding by public key, and contact requests

    /** Add a contact from a public key they handed over as text or as a file, and ask them to
     *  add this identity back.
     *
     *  The request is sent before anything is stored. The relay refuses a deposit to a
     *  fingerprint with no account, which is the only way to learn that the key belongs to
     *  nobody on this relay, and a contact who can never be reached is not worth keeping. The
     *  contact is added unverified: the key arrived over whatever channel the text did, so the
     *  safety number is what confirms it. Until they accept, they are shown as waiting. */
    suspend fun addContactByKey(input: ByteArray): AddByKeyResult {
        val key = when (val inspected = CPContactKey.inspect(input)) {
            is CPContactKey.Result.Usable -> inspected
            CPContactKey.Result.SecretKey -> return AddByKeyResult.SecretKey
            CPContactKey.Result.NotAKey -> return AddByKeyResult.NotAKey
            CPContactKey.Result.Unsupported -> return AddByKeyResult.Unsupported
        }
        val contact = PairingSupport.consistentContact(key.fingerprint, key.armoredPublicKey, TrustLevel.UNVERIFIED)
            ?.copy(name = key.name)
            ?: return AddByKeyResult.NotAKey
        if (contact.fingerprint == identity) return AddByKeyResult.OwnKey
        contacts.contact(contact.fingerprint)?.let { return AddByKeyResult.AlreadyContact(it) }
        // Adding someone's key yourself overrides having declined them, and if their request is
        // already waiting here, this is the same as accepting it.
        requests?.clearDeclined(contact.fingerprint)
        requests?.requests?.firstOrNull { it.fingerprint == contact.fingerprint }?.let { waiting ->
            return try {
                AddByKeyResult.Added(acceptContactRequest(waiting))
            } catch (e: PairingException.PeerNeedsUpdate) {
                AddByKeyResult.Unsupported
            } catch (e: Exception) {
                AddByKeyResult.CouldNotSend
            }
        }
        try {
            store().sendContactRequest(name = profileName(), to = contact)
        } catch (e: RelayException) {
            return if (e.status == 404) AddByKeyResult.NotOnRelay else AddByKeyResult.CouldNotSend
        } catch (e: Exception) {
            return AddByKeyResult.CouldNotSend
        }
        contacts.add(contact)
        setAwaiting(contact.fingerprint.hex, true)
        store().sendCaps(to = contact)
        store().sendProfile(name = profileName(), to = contact)
        return AddByKeyResult.Added(contact)
    }

    /** Accept a contact request: add the person, unverified, and tell them about this app and
     *  this identity's name. A v6 identity holds the same line as when pairing: it does not add
     *  someone whose app could not add it back. The request says what their app supports. */
    suspend fun acceptContactRequest(request: ContactRequest): Contact {
        if (!PairingCaps.canPair(identity, request.fingerprint, request.caps)) throw PairingException.PeerNeedsUpdate()
        val contact = PairingSupport.consistentContact(request.fingerprint.hex, request.armoredPublicKey, TrustLevel.UNVERIFIED)
            ?.copy(name = request.name, caps = request.caps)
            ?: run {
                requests?.remove(request.fingerprint)
                throw PairingException.KeyMismatch()
            }
        contacts.add(contact)
        requests?.remove(request.fingerprint)
        store().sendCaps(to = contact)
        store().sendProfile(name = profileName(), to = contact)
        // What they sent while waiting was held; it opens now that they are a contact.
        scope?.launch { try { store().refresh() } catch (e: Exception) { } }
        return contact
    }

    /** Decline a contact request. Nothing is sent; the same person asking again is ignored. */
    fun declineContactRequest(request: ContactRequest) {
        requests?.decline(request.fingerprint)
    }

    /** ChatStore's contactRequest hook: keep a request whose envelope checked out. */
    fun keepContactRequest(fingerprint: Fingerprint, armoredPublicKey: String, name: String?, caps: List<String>?): Boolean =
        requests?.add(ContactRequest(fingerprint, armoredPublicKey, name, caps, System.currentTimeMillis() / 1000)) ?: false

    /** Offerer side, from the responder's pair-complete op. Called under ChatStore's receive
     *  lock, so the profile reply is launched rather than sent inline. */
    fun completeFromPeer(token: String, responderPubkey: String): Boolean {
        val pending = synchronized(lock) { loadPending().firstOrNull { it.token == token } } ?: return false
        val fpr = CPKeyInfo.primaryFingerprint(responderPubkey) ?: return false
        val trust = if (pending.inPerson) TrustLevel.VERIFIED else TrustLevel.UNVERIFIED
        val contact = PairingSupport.consistentContact(fpr, responderPubkey, trust) ?: return false
        if (contact.fingerprint == identity) return false
        completed[token] = contact
        contacts.add(contact)
        if (pending.inPerson) contacts.markVerified(contact.fingerprint)
        forget(token)
        val name = profileName()
        scope?.launch {
            store().sendCaps(to = contact)
            store().sendProfile(name = name, to = contact)
        }
        return true
    }

    private fun forget(token: String) = synchronized(lock) {
        savePending(loadPending().filterNot { it.token == token })
    }

    private fun markRelayGone(token: String) = synchronized(lock) {
        savePending(loadPending().map { if (it.token == token) it.copy(relayGone = true) else it })
    }

    private fun loadPending(): List<Pending> {
        val raw = prefs.getString(prefsKey) ?: return emptyList()
        return try {
            val arr = JSONArray(raw)
            (0 until arr.length()).map { i ->
                val o = arr.getJSONObject(i)
                Pending(
                    token = o.getString("token"),
                    name = if (o.has("name") && !o.isNull("name")) o.getString("name") else null,
                    expiresAt = if (o.has("expiresAt") && !o.isNull("expiresAt")) o.getLong("expiresAt") else null,
                    inPerson = o.optBoolean("inPerson", false),
                    createdAt = o.optLong("createdAt", System.currentTimeMillis() / 1000),
                    relayGone = o.optBoolean("relayGone", false)
                )
            }
        } catch (e: Exception) {
            emptyList()
        }
    }

    private fun savePending(list: List<Pending>) {
        val arr = JSONArray()
        for (p in list) {
            val o = JSONObject().put("token", p.token).put("inPerson", p.inPerson)
                .put("createdAt", p.createdAt).put("relayGone", p.relayGone)
            if (p.name != null) o.put("name", p.name)
            if (p.expiresAt != null) o.put("expiresAt", p.expiresAt)
            arr.put(o)
        }
        prefs.putString(prefsKey, if (list.isEmpty()) null else arr.toString())
    }
}
