package io.github.picocrypt_ng.picocrypt_ng

import org.json.JSONArray
import org.json.JSONObject

/** One portable identity owned by a single vault slot. Private halves are Base64. */
data class VaultIdentity(
    val name: String,
    val agreementPrivate: String,
    val signingSeed: String,
    val publicIdentity: String,
    val fingerprint: String = "",
    val createdAtMs: Long = 0,
    val expiresAtMs: Long? = null,
)

/** One contact owned by a single vault slot; publicIdentity is a 3DNI1 string. */
data class VaultContact(
    val name: String,
    val publicIdentity: String,
    val fingerprint: String,
    val createdAtMs: Long = 0,
)

/** Everything one slot holds. No list is shared between slots. */
data class VaultSlotContent(
    val entries: List<VaultEntry> = emptyList(),
    val identities: List<VaultIdentity> = emptyList(),
    val contacts: List<VaultContact> = emptyList(),
)

/**
 * Vault slot schema v2: entries (keys), identities and contacts, all
 * inside the encrypted slot. Schema v1 (entries only, no version field)
 * still decodes, so existing vaults open unchanged and upgrade on the
 * next save.
 *
 * Announced limits per slot: 100 contacts, 100 keys (entries plus
 * identities), names at most 64 UTF-8 bytes, secrets at most 192 UTF-8
 * bytes. The worst case under these limits fits the 64 KiB slot; a
 * unit test proves it.
 */
object VaultSchema {
    const val VERSION = 2
    const val MAX_CONTACTS = 100
    const val MAX_KEYS = 100
    const val MAX_NAME_BYTES = 64
    const val MAX_SECRET_BYTES = 192
    const val MAX_CONTENT_BYTES = 64 * 1024 - 42 - 16 - 4

    class VaultFullException : Exception("vault slot full")

    fun encode(content: VaultSlotContent): String {
        validate(content)
        // Compact keys and no stored fingerprint/public copy: both are
        // derived from the stored material, which is what makes the
        // announced worst case fit the slot.
        val entries = JSONArray()
        for (e in content.entries) {
            entries.put(
                JSONObject().put("n", e.name).put("s", e.secret).put("t", e.type)
                    .put("c", e.createdAtMs)
                    .apply { e.expiresAtMs?.let { put("x", it) } }
                    .put("w", e.wrapped),
            )
        }
        val identities = JSONArray()
        for (i in content.identities) {
            identities.put(
                JSONObject().put("n", i.name).put("a", i.agreementPrivate)
                    .put("g", i.signingSeed).put("c", i.createdAtMs)
                    .apply { i.expiresAtMs?.let { put("x", it) } },
            )
        }
        val contacts = JSONArray()
        for (c in content.contacts) {
            contacts.put(
                JSONObject().put("n", c.name).put("p", c.publicIdentity)
                    .put("c", c.createdAtMs),
            )
        }
        val encoded = JSONObject().put("schema", VERSION).put("entries", entries)
            .put("identities", identities).put("contacts", contacts).toString()
        if (encoded.toByteArray(Charsets.UTF_8).size > MAX_CONTENT_BYTES) {
            throw VaultFullException()
        }
        return encoded
    }

    fun decode(text: String): VaultSlotContent {
        val root = JSONObject(text)
        val version = root.optInt("schema", 1)
        require(version == 1 || version == VERSION) { "unknown vault schema" }
        val entries = mutableListOf<VaultEntry>()
        val entryArray = root.optJSONArray("entries") ?: JSONArray()
        for (i in 0 until entryArray.length()) {
            val o = entryArray.getJSONObject(i)
            entries += VaultEntry(
                name = o.optString("n", o.optString("name")),
                secret = o.optString("s", o.optString("secret")),
                type = o.optString("t", o.optString("type", VaultEntry.TYPE_PASSWORD)),
                createdAtMs = o.optLong("c", o.optLong("created", 0)),
                expiresAtMs = if (o.has("x")) o.optLong("x") else if (o.has("expires")) o.optLong("expires") else null,
                wrapped = o.optBoolean("w", o.optBoolean("wrapped", false)),
            )
        }
        val identities = mutableListOf<VaultIdentity>()
        val identityArray = root.optJSONArray("identities") ?: JSONArray()
        for (i in 0 until identityArray.length()) {
            val o = identityArray.getJSONObject(i)
            identities += VaultIdentity(
                name = o.optString("n"),
                agreementPrivate = o.optString("a"),
                signingSeed = o.optString("g"),
                publicIdentity = o.optString("public"),
                createdAtMs = o.optLong("c", 0),
                expiresAtMs = if (o.has("x")) o.optLong("x") else null,
            )
        }
        val contacts = mutableListOf<VaultContact>()
        val contactArray = root.optJSONArray("contacts") ?: JSONArray()
        for (i in 0 until contactArray.length()) {
            val o = contactArray.getJSONObject(i)
            contacts += VaultContact(
                o.optString("n", o.optString("name")),
                o.optString("p", o.optString("public")),
                o.optString("fingerprint"), o.optLong("c", o.optLong("created", 0)),
            )
        }
        return VaultSlotContent(entries, identities, contacts)
    }

    /** Throws [VaultFullException] with a clear full error when a limit is hit. */
    fun validate(content: VaultSlotContent) {
        if (content.contacts.size > MAX_CONTACTS) throw VaultFullException()
        if (content.entries.size + content.identities.size > MAX_KEYS) throw VaultFullException()
        val names = content.entries.map { it.name } + content.identities.map { it.name } +
            content.contacts.map { it.name }
        if (names.any { it.toByteArray(Charsets.UTF_8).size > MAX_NAME_BYTES }) {
            throw VaultFullException()
        }
        if (content.entries.any {
                !it.wrapped && it.secret.toByteArray(Charsets.UTF_8).size > MAX_SECRET_BYTES
            }
        ) {
            throw VaultFullException()
        }
    }
}
