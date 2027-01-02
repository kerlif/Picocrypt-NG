package io.github.picocrypt_ng.picocrypt_ng
import org.junit.Assert.*
import org.junit.Test
class P0FixTest {
 @Test fun contactPayloadHasOnlySelectedEntries() {
  val c = VaultSlotContent(entries=listOf(VaultEntry("a","1"),VaultEntry("b","2")),
    identities=listOf(VaultIdentity("id","priv","seed","pub","fp",0)),
    contacts=listOf(VaultContact("c","pub","fp",0)))
  val d = VaultSchema.decode(VaultViewModel.contactExportPayload(c,setOf(0)))
  assertEquals(listOf("a"), d.entries.map{it.name}); assertTrue(d.identities.isEmpty()); assertTrue(d.contacts.isEmpty())
 }
 @Test fun decoyHasNoFixedContent(){ assertTrue(VaultViewModel.decoyEntries().isEmpty()) }
}
