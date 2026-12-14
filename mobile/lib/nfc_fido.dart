// SPDX-License-Identifier: GPL-3.0-or-later
// hardware nfc fido2 slots for the vault: wraps the vault container key under
// an hmac-secret (or ecdsa assertion signature) or a recovery key, with
// hkdf-sha256 + sha-256-ctr + hmac-sha256 encrypt-then-mac.
import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:math';

import 'package:crypto/crypto.dart';
import 'package:flutter/services.dart';

/// unlock policy chosen inside the vault
enum NfcUnlockMode {
  /// vault pin + nfc tap (2fa)
  pinAndTap,

  /// nfc tap alone on the pin keypad
  tapOnly;

  static NfcUnlockMode fromWire(String? s) =>
      s == 'tap_only' ? NfcUnlockMode.tapOnly : NfcUnlockMode.pinAndTap;

  String get wire => this == NfcUnlockMode.tapOnly ? 'tap_only' : 'pin_and_tap';
}

class VaultNfcSlot {
  const VaultNfcSlot({
    required this.id,
    required this.label,
    required this.kind,
    required this.credentialId,
    required this.publicKey,
    required this.hmacSecret,
    required this.saltHex,
    required this.nonceHex,
    required this.cipherHex,
    required this.tagHex,
  });

  final String id;
  final String label;

  /// 'fido2', 'ndef', 'recovery', or 'none'
  final String kind;
  final String credentialId;
  final String publicKey;
  final bool hmacSecret;
  final String saltHex;
  final String nonceHex;
  final String cipherHex;
  final String tagHex;

  bool get isNdef => kind == 'ndef';
  bool get isRecovery => kind == 'recovery';
  bool get isDummy => kind == 'none';

  Map<String, Object?> toJson() => {
    'id': id,
    'label': label,
    'kind': kind,
    'cid': credentialId,
    'pk': publicKey,
    'hs': hmacSecret,
    'salt': saltHex,
    'n': nonceHex,
    'c': cipherHex,
    't': tagHex,
  };

  static VaultNfcSlot? fromJson(Object? raw) {
    if (raw is! Map) return null;
    final id = raw['id'];
    final label = raw['label'];
    final kind = raw['kind'];
    final cid = raw['cid'];
    final pk = raw['pk'];
    final hs = raw['hs'];
    final salt = raw['salt'];
    final n = raw['n'];
    final c = raw['c'];
    final t = raw['t'];
    if (id is! String ||
        label is! String ||
        kind is! String ||
        cid is! String ||
        pk is! String ||
        hs is! bool ||
        salt is! String ||
        n is! String ||
        c is! String ||
        t is! String) {
      return null;
    }
    return VaultNfcSlot(
      id: id,
      label: label,
      kind: kind,
      credentialId: cid,
      publicKey: pk,
      hmacSecret: hs,
      saltHex: salt,
      nonceHex: n,
      cipherHex: c,
      tagHex: t,
    );
  }
}

class VaultNfcConfig {
  const VaultNfcConfig({
    this.mode = NfcUnlockMode.pinAndTap,
    this.pinFallbackDisabled = false,
    this.slots = const [],
  });

  final NfcUnlockMode mode;
  final bool pinFallbackDisabled;
  final List<VaultNfcSlot> slots;

  bool get enabled => slots.any((s) => !s.isRecovery && !s.isDummy);
  List<VaultNfcSlot> get fidoSlots => [
    for (final s in slots)
      if (!s.isRecovery && !s.isDummy) s,
  ];
  List<VaultNfcSlot> get recoverySlots => [
    for (final s in slots)
      if (s.isRecovery) s,
  ];

  // fixed-shape dummy record so every install holds the same storage key
  static VaultNfcConfig dummy() => VaultNfcConfig(
    slots: [
      VaultNfcSlot(
        id: VaultSlotCrypto.randomHex(8),
        label: 'NFC Key #1',
        kind: 'none',
        credentialId: VaultSlotCrypto.randomHex(32),
        publicKey: VaultSlotCrypto.randomHex(77),
        hmacSecret: false,
        saltHex: VaultSlotCrypto.randomHex(32),
        nonceHex: VaultSlotCrypto.randomHex(16),
        cipherHex: VaultSlotCrypto.randomHex(64),
        tagHex: VaultSlotCrypto.randomHex(32),
      ),
    ],
  );

  VaultNfcConfig copyWith({
    NfcUnlockMode? mode,
    bool? pinFallbackDisabled,
    List<VaultNfcSlot>? slots,
  }) => VaultNfcConfig(
    mode: mode ?? this.mode,
    pinFallbackDisabled: pinFallbackDisabled ?? this.pinFallbackDisabled,
    slots: slots ?? this.slots,
  );

  String encode() => jsonEncode({
    'v': 1,
    'm': mode.wire,
    'no_pin': pinFallbackDisabled,
    's': [for (final s in slots) s.toJson()],
  });

  static VaultNfcConfig decode(String? raw) {
    if (raw == null || raw.isEmpty) return const VaultNfcConfig();
    try {
      final j = jsonDecode(raw);
      if (j is! Map || j['v'] != 1) return const VaultNfcConfig();
      final list = <VaultNfcSlot>[];
      final rawSlots = j['s'];
      if (rawSlots is List) {
        for (final item in rawSlots) {
          final parsed = VaultNfcSlot.fromJson(item);
          if (parsed != null) list.add(parsed);
        }
      }
      return VaultNfcConfig(
        mode: NfcUnlockMode.fromWire(j['m'] as String?),
        pinFallbackDisabled: j['no_pin'] == true,
        slots: list,
      );
    } catch (_) {
      return const VaultNfcConfig();
    }
  }
}

// pure-dart hkdf-sha256 + sha-256 ctr + hmac-sha256 encrypt-then-mac for
// wrapping the 32-byte vault key inside each independent slot.
class VaultSlotCrypto {
  static final _rng = Random.secure();

  static String randomHex(int bytes) =>
      _toHex(List<int>.generate(bytes, (_) => _rng.nextInt(256)));

  static VaultNfcSlot wrapFidoSlot({
    required String id,
    required String label,
    required String credentialId,
    required String publicKey,
    required bool hmacSecret,
    required String saltHex,
    required String secretHex,
    required String vaultKeyHex,
    String? pin,
  }) {
    final secretBytes = _fromHex(secretHex)!;
    final ikm = pin == null ? secretBytes : [...secretBytes, ...utf8.encode(pin)];
    return _wrapWithIkm(
      id: id,
      label: label,
      kind: 'fido2',
      credentialId: credentialId,
      publicKey: publicKey,
      hmacSecret: hmacSecret,
      saltHex: saltHex,
      ikm: ikm,
      vaultKeyHex: vaultKeyHex,
    );
  }

  static VaultNfcSlot wrapNdefSlot({
    required String id,
    required String label,
    required String credentialId,
    required String secretHex,
    required String vaultKeyHex,
    String? pin,
  }) {
    final secretBytes = _fromHex(secretHex)!;
    final ikm = pin == null ? secretBytes : [...secretBytes, ...utf8.encode(pin)];
    return _wrapWithIkm(
      id: id,
      label: label,
      kind: 'ndef',
      credentialId: credentialId,
      publicKey: '',
      hmacSecret: false,
      saltHex: randomHex(32),
      ikm: ikm,
      vaultKeyHex: vaultKeyHex,
    );
  }

  static VaultNfcSlot wrapRecoverySlot({
    required String id,
    required String label,
    required String recoveryKeyHex,
    required String vaultKeyHex,
  }) {
    final saltHex = randomHex(32);
    final ikm = _fromHex(recoveryKeyHex) ?? utf8.encode(recoveryKeyHex);
    return _wrapWithIkm(
      id: id,
      label: label,
      kind: 'recovery',
      credentialId: '',
      publicKey: '',
      hmacSecret: false,
      saltHex: saltHex,
      ikm: ikm,
      vaultKeyHex: vaultKeyHex,
    );
  }

  static String? unwrapFidoSlot(
    VaultNfcSlot slot, {
    required String secretHex,
    String? pin,
  }) {
    if (slot.isRecovery || slot.isDummy) return null;
    final secretBytes = _fromHex(secretHex);
    if (secretBytes == null) return null;
    final ikm = pin == null ? secretBytes : [...secretBytes, ...utf8.encode(pin)];
    return _unwrapWithIkm(slot, ikm);
  }

  static String? unwrapRecoverySlot(VaultNfcSlot slot, String recoveryKey) {
    if (!slot.isRecovery) return null;
    final clean = recoveryKey.trim().toLowerCase().replaceAll(RegExp(r'[\s-]+'), '');
    final ikm = _fromHex(clean) ?? utf8.encode(recoveryKey.trim());
    return _unwrapWithIkm(slot, ikm);
  }

  static VaultNfcSlot _wrapWithIkm({
    required String id,
    required String label,
    required String kind,
    required String credentialId,
    required String publicKey,
    required bool hmacSecret,
    required String saltHex,
    required List<int> ikm,
    required String vaultKeyHex,
  }) {
    final salt = _fromHex(saltHex)!;
    final plain = utf8.encode(vaultKeyHex);
    final nonce = List<int>.generate(16, (_) => _rng.nextInt(256));
    final (encKey, macKey) = _deriveKeys(ikm, salt);
    final cipher = _ctrXor(encKey, nonce, plain);
    final tag = _computeTag(macKey, nonce, id, cipher);
    return VaultNfcSlot(
      id: id,
      label: label,
      kind: kind,
      credentialId: credentialId,
      publicKey: publicKey,
      hmacSecret: hmacSecret,
      saltHex: saltHex,
      nonceHex: _toHex(nonce),
      cipherHex: _toHex(cipher),
      tagHex: _toHex(tag),
    );
  }

  static String? _unwrapWithIkm(VaultNfcSlot slot, List<int> ikm) {
    final salt = _fromHex(slot.saltHex);
    final nonce = _fromHex(slot.nonceHex);
    final cipher = _fromHex(slot.cipherHex);
    final tag = _fromHex(slot.tagHex);
    if (salt == null || nonce == null || cipher == null || tag == null) {
      return null;
    }
    final (encKey, macKey) = _deriveKeys(ikm, salt);
    final expected = _computeTag(macKey, nonce, slot.id, cipher);
    if (!_constTimeEq(tag, expected)) return null;
    final plain = _ctrXor(encKey, nonce, cipher);
    try {
      return utf8.decode(plain);
    } catch (_) {
      return null;
    }
  }

  static (List<int>, List<int>) _deriveKeys(List<int> ikm, List<int> salt) {
    final prk = Hmac(sha256, salt).convert(ikm).bytes;
    final info = utf8.encode('hkryfo-vault-nfc-v1');
    final t1 = Hmac(sha256, prk).convert([...info, 0x01]).bytes;
    final t2 = Hmac(sha256, prk).convert([...t1, ...info, 0x02]).bytes;
    return (t1, t2);
  }

  static List<int> _ctrXor(List<int> key, List<int> nonce, List<int> data) {
    final out = List<int>.filled(data.length, 0);
    var offset = 0;
    var counter = 0;
    while (offset < data.length) {
      final block = Hmac(sha256, key).convert([
        ...nonce,
        (counter >> 24) & 0xFF,
        (counter >> 16) & 0xFF,
        (counter >> 8) & 0xFF,
        counter & 0xFF,
      ]).bytes;
      for (var i = 0; i < block.length && offset < data.length; i++, offset++) {
        out[offset] = data[offset] ^ block[i];
      }
      counter++;
    }
    return out;
  }

  static List<int> _computeTag(
    List<int> macKey,
    List<int> nonce,
    String id,
    List<int> cipher,
  ) => Hmac(
    sha256,
    macKey,
  ).convert([...nonce, ...utf8.encode(id), ...cipher]).bytes;

  static bool _constTimeEq(List<int> a, List<int> b) {
    if (a.length != b.length) return false;
    var diff = 0;
    for (var i = 0; i < a.length; i++) {
      diff |= a[i] ^ b[i];
    }
    return diff == 0;
  }

  static String _toHex(List<int> bytes) =>
      bytes.map((b) => b.toRadixString(16).padLeft(2, '0')).join();

  static List<int>? _fromHex(String s) {
    if (s.isEmpty || s.length.isOdd) return null;
    try {
      return [
        for (var i = 0; i < s.length; i += 2)
          int.parse(s.substring(i, i + 2), radix: 16),
      ];
    } catch (_) {
      return null;
    }
  }
}

class NfcFidoEvent {
  const NfcFidoEvent({
    required this.ok,
    this.kind,
    this.credentialId,
    this.publicKey,
    this.hmacSecret = false,
    this.secret,
    this.error,
    this.message,
  });

  final bool ok;
  final String? kind;
  final String? credentialId;
  final String? publicKey;
  final bool hmacSecret;
  final String? secret;
  final String? error;
  final String? message;

  static NfcFidoEvent fromMap(Map<Object?, Object?> m) => NfcFidoEvent(
    ok: m['ok'] == true,
    kind: m['kind'] as String?,
    credentialId: m['credentialId'] as String?,
    publicKey: m['publicKey'] as String?,
    hmacSecret: m['hmacSecret'] == true,
    secret: m['secret'] as String?,
    error: m['error'] as String?,
    message: m['message'] as String?,
  );
}

class PlatformNfcFido {
  PlatformNfcFido._() {
    _ch.setMethodCallHandler((call) async {
      if (call.method == 'onResult' && call.arguments is Map) {
        _events.add(NfcFidoEvent.fromMap(call.arguments as Map));
      }
    });
  }

  static final PlatformNfcFido instance = PlatformNfcFido._();
  static const _ch = MethodChannel('kryfo/nfc_fido');
  static const rpId = 'work.dreadful.kryfo';

  final _events = StreamController<NfcFidoEvent>.broadcast();
  Stream<NfcFidoEvent> get events => _events.stream;

  Future<({bool supported, bool enabled})> isAvailable() async {
    if (!Platform.isAndroid) return (supported: false, enabled: false);
    try {
      final r = await _ch.invokeMethod<Map<Object?, Object?>>('isAvailable');
      return (
        supported: r?['supported'] == true,
        enabled: r?['enabled'] == true,
      );
    } catch (_) {
      return (supported: false, enabled: false);
    }
  }

  Future<bool> startEnroll({
    required String userIdHex,
    required String saltHex,
    String userName = 'H-Kryfo Vault',
    String? fidoPin,
  }) async {
    if (!Platform.isAndroid) return false;
    try {
      return await _ch.invokeMethod<bool>('startEnroll', {
            'rpId': rpId,
            'userIdHex': userIdHex,
            'userName': userName,
            'saltHex': saltHex,
            if (fidoPin != null && fidoPin.isNotEmpty) 'fidoPin': fidoPin,
          }) ==
          true;
    } catch (_) {
      return false;
    }
  }

  Future<bool> startNdefEnroll() async {
    if (!Platform.isAndroid) return false;
    try {
      return await _ch.invokeMethod<bool>('startNdefEnroll') == true;
    } catch (_) {
      return false;
    }
  }

  Future<bool> startUnlock({
    required List<String> credentialIdsHex,
    required String challengeHex,
    String? saltHex,
    bool allowNdef = false,
  }) async {
    if (!Platform.isAndroid || (credentialIdsHex.isEmpty && !allowNdef)) {
      return false;
    }
    try {
      return await _ch.invokeMethod<bool>('startUnlock', {
            'rpId': rpId,
            'credentialIdsHex': credentialIdsHex,
            'challengeHex': challengeHex,
            'saltHex': saltHex,
            'allowNdef': allowNdef,
          }) ==
          true;
    } catch (_) {
      return false;
    }
  }

  Future<void> stop() async {
    if (!Platform.isAndroid) return;
    try {
      await _ch.invokeMethod<void>('stop');
    } catch (_) {}
  }
}
