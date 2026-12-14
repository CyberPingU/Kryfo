// SPDX-License-Identifier: GPL-3.0-or-later
import 'package:flutter_test/flutter_test.dart';
import 'package:kryfo/nfc_fido.dart';

void main() {
  test('tapOnly fido slot wraps and unwraps vault key', () {
    final secret = VaultSlotCrypto.randomHex(32);
    final salt = VaultSlotCrypto.randomHex(32);
    const vaultKey =
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

    final slot = VaultSlotCrypto.wrapFidoSlot(
      id: 'slot1',
      label: 'Thetis #1',
      credentialId: 'aabbccdd',
      publicKey: '11223344',
      hmacSecret: true,
      saltHex: salt,
      secretHex: secret,
      vaultKeyHex: vaultKey,
    );

    expect(VaultSlotCrypto.unwrapFidoSlot(slot, secretHex: secret), vaultKey);
    expect(
      VaultSlotCrypto.unwrapFidoSlot(
        slot,
        secretHex: VaultSlotCrypto.randomHex(32),
      ),
      isNull,
    );
  });

  test('pinAndTap fido slot requires both pin and hardware secret', () {
    final secret = VaultSlotCrypto.randomHex(32);
    final salt = VaultSlotCrypto.randomHex(32);
    const vaultKey =
        'fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210';

    final slot = VaultSlotCrypto.wrapFidoSlot(
      id: 'slot2',
      label: 'Thetis #2',
      credentialId: 'deadbeef',
      publicKey: '55667788',
      hmacSecret: true,
      saltHex: salt,
      secretHex: secret,
      vaultKeyHex: vaultKey,
      pin: '1337',
    );

    expect(VaultSlotCrypto.unwrapFidoSlot(slot, secretHex: secret), isNull);
    expect(
      VaultSlotCrypto.unwrapFidoSlot(slot, secretHex: secret, pin: '0000'),
      isNull,
    );
    expect(
      VaultSlotCrypto.unwrapFidoSlot(slot, secretHex: secret, pin: '1337'),
      vaultKey,
    );
  });

  test('recovery slot and config encode/decode roundtrip', () {
    final rec = VaultSlotCrypto.randomHex(32);
    const vaultKey =
        'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa';
    final rSlot = VaultSlotCrypto.wrapRecoverySlot(
      id: 'rec1',
      label: 'Recovery #1',
      recoveryKeyHex: rec,
      vaultKeyHex: vaultKey,
    );

    final cfg = VaultNfcConfig(
      mode: NfcUnlockMode.tapOnly,
      pinFallbackDisabled: true,
      slots: [rSlot],
    );
    final decoded = VaultNfcConfig.decode(cfg.encode());
    expect(decoded.mode, NfcUnlockMode.tapOnly);
    expect(decoded.pinFallbackDisabled, isTrue);
    expect(decoded.recoverySlots, hasLength(1));
    expect(
      VaultSlotCrypto.unwrapRecoverySlot(
        decoded.recoverySlots.first,
        rec.toUpperCase(),
      ),
      vaultKey,
    );
    expect(
      VaultSlotCrypto.unwrapRecoverySlot(decoded.recoverySlots.first, 'wrong'),
      isNull,
    );
  });

  test('dummy config is indistinguishable in shape but reports disabled', () {
    final d = VaultNfcConfig.dummy();
    final decoded = VaultNfcConfig.decode(d.encode());
    expect(decoded.enabled, isFalse);
    expect(decoded.fidoSlots, isEmpty);
    expect(decoded.recoverySlots, isEmpty);
    expect(decoded.slots, hasLength(1));
    expect(decoded.slots.first.isDummy, isTrue);
  });

  test('ndef slot wraps and unwraps in both tapOnly and pinAndTap', () {
    final secret = VaultSlotCrypto.randomHex(32);
    const vaultKey =
        '0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef';

    final tapSlot = VaultSlotCrypto.wrapNdefSlot(
      id: 'ndef1',
      label: 'NFC Tag #1',
      credentialId: '00112233445566778899aabbccddeeff',
      secretHex: secret,
      vaultKeyHex: vaultKey,
    );
    expect(tapSlot.isNdef, isTrue);
    expect(VaultSlotCrypto.unwrapFidoSlot(tapSlot, secretHex: secret), vaultKey);
    expect(
      VaultSlotCrypto.unwrapFidoSlot(
        tapSlot,
        secretHex: VaultSlotCrypto.randomHex(32),
      ),
      isNull,
    );

    final pinSlot = VaultSlotCrypto.wrapNdefSlot(
      id: 'ndef2',
      label: 'NFC Tag #2',
      credentialId: 'ffeeddccbbaa99887766554433221100',
      secretHex: secret,
      vaultKeyHex: vaultKey,
      pin: '4242',
    );
    expect(pinSlot.isNdef, isTrue);
    expect(VaultSlotCrypto.unwrapFidoSlot(pinSlot, secretHex: secret), isNull);
    expect(
      VaultSlotCrypto.unwrapFidoSlot(pinSlot, secretHex: secret, pin: '4242'),
      vaultKey,
    );
  });
}
