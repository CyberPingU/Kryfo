// SPDX-License-Identifier: GPL-3.0-or-later
// the pins on one page, each with its outcome spelled out. in a decoy
// session the page works on the decoy's own pins and shows what a fresh
// install would. hidden chats read "Set up" everywhere but inside them, so
// the page never says whether there are any.
import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart' hide LockState;
import 'package:flutter/services.dart';

import '../dlog.dart';
import '../lock_state.dart';
import '../nfc_fido.dart';
import '../theme.dart';
import '../widgets/ease_size.dart';
import '../widgets/halo_buttons.dart';
import '../widgets/halo_sheet.dart';
import '../widgets/halo_switch.dart';
import '../widgets/motion.dart' show haloRoute;
import '../widgets/press_scale.dart';
import '../widgets/sheet_handle.dart';
import '../widgets/stagger_in.dart';
import '../widgets/swap.dart';
import '../widgets/unfold.dart';
import 'hide_picker.dart';
import 'lock_setup_screen.dart';
import 'pin_flow_screen.dart';
import 'update_pins_screen.dart';
import '../widgets/confirm_sheet.dart';
import '../l10n/l10n.dart';
import '../wide/read_width.dart' show DeskPage;

class PinsScreen extends StatefulWidget {
  const PinsScreen({super.key, this.lock, this.host = const PinsHost()});
  // the app's own lock when null
  final LockState? lock;
  final PinsHost host;
  @override
  State<PinsScreen> createState() => _PinsScreenState();
}

class _PinsScreenState extends State<PinsScreen> {
  // closed until asked for: most people only ever need the first card
  bool _open = false;

  LockState get _lock => widget.lock ?? lockState;

  @override
  void initState() {
    super.initState();
    unawaited(_lock.recheckFinger());
    unawaited(_lock.recheckKey());
  }

  Future<void> _typePins() async {
    HapticFeedback.selectionClick();
    await Navigator.of(context).push(haloRoute(UpdatePinsScreen(lock: _lock)));
  }

  Future<void> _cardDone() async {
    HapticFeedback.mediumImpact();
    await _lock.cardFinished();
  }

  PinsHost get _host => widget.host;

  // the decoy row, as this session should show it
  bool get _decoyOn => _lock.inDecoy ? _lock.decoyPinOn : _host.hasDecoy;

  // the fingerprint switch moves as it is tapped, and goes back if the
  // phone would not take it, with a line that says so
  bool? _fingerTo;
  Future<void> _flipFinger() async {
    if (_fingerTo != null) return;
    HapticFeedback.selectionClick();
    final to = !_lock.biometric;
    // a finger in place of the pin weakens the lock: the pin first
    if (to && !await _pinFirst()) return;
    if (!mounted || _fingerTo != null || _lock.biometric == to) return;
    setState(() => _fingerTo = to);
    var taken = true;
    try {
      taken = await _lock.setBiometric(to);
    } finally {
      if (mounted) setState(() => _fingerTo = null);
    }
    if (to && !taken && mounted && _lock.fingerOffered && !_lock.biometric) {
      HapticFeedback.heavyImpact();
      showHaloToast(context, l10n.pinsFingerRefused);
    }
  }

  // a change that weakens the lock asks for the pin there is first, as a
  // new decoy pin does. in the decoy that is the decoy's own
  Future<bool> _pinFirst() async {
    if (!mounted) return false;
    return askPin(context, _lock);
  }

  @visibleForTesting
  Future<void> _turnOff() async {
    // hidden chats need the lock: they come back to the chat list first
    if (_lock.inVault) {
      final remove = await showConfirmSheet(
        context,
        title: l10n.pinsTurnOffTheApp,
        line: l10n.pinsTurnOffHiddenFirst,
        yes: l10n.pinsRemoveHiddenChats,
        rose: false,
      );
      if (remove) await _removeHidden();
      return;
    }
    final decoy = !_lock.inDecoy && _host.hasDecoy;
    final ok = await showConfirmSheet(
      context,
      title: l10n.pinsTurnOffTheApp,
      line: decoy
          ? l10n.pinsTurnOffWithDecoyShown
          : l10n.pinsThePinGoesAndShown,
      yes: l10n.pinsTurnOff,
    );
    if (!ok || !await _pinFirst()) return;
    if (decoy) await _host.removeDecoy();
    // any hidden chats go with the lock, and the line above reads the same
    // whether there are any. a turn off in the decoy only pauses the lock:
    // it deletes nothing, the decoy's own hidden chats included
    if (!_lock.inDecoy) {
      try {
        await _host.destroyVault();
      } catch (e) {
        // its entry went first: no pin opens what is left, and the next
        // setup clears it
        dlog('lock: hidden chats not all gone (${e.runtimeType})');
      }
      await _lock.disablePanicPin();
    }
    await _lock.disable();
  }

  Future<void> _flow(PinFlow f, {bool change = false}) async {
    HapticFeedback.selectionClick();
    await Navigator.of(context).push(
      haloRoute(
        PinFlowScreen(flow: f, skipIntro: change, lock: _lock, host: _host),
      ),
    );
  }

  Future<void> _wipeRow() async {
    if (!_lock.panicEnabled) return _flow(PinFlow.wipe);
    final r = await showChangeOrRemoveSheet(
      context,
      title: l10n.pinsWipePin,
      line: l10n.pinsWipeLineShown,
      change: l10n.pinsChangeWipePin,
      remove: l10n.pinsRemove,
    );
    if (!mounted || r == null) return;
    if (r == 'change') return _flow(PinFlow.wipe, change: true);
    final ok = await showConfirmSheet(
      context,
      title: l10n.pinsRemoveTheWipePin,
      line: l10n.pinsTheLockScreenKeeps,
      yes: l10n.commonRemove,
    );
    if (ok && await _pinFirst()) await _lock.disablePanicPin();
  }

  Future<void> _decoyRow() async {
    if (!_decoyOn) return _flow(PinFlow.decoy);
    final r = await showChangeOrRemoveSheet(
      context,
      title: l10n.pinsDecoyPin,
      line: l10n.pinsDecoyLine,
      change: l10n.pinsChangeDecoyPin,
      remove: l10n.pinsRemove,
    );
    if (!mounted || r == null) return;
    if (r == 'change') return _flow(PinFlow.decoy, change: true);
    final ok = await showConfirmSheet(
      context,
      title: l10n.pinsRemoveTheDecoyPin,
      line: l10n.pinsTheDecoyGoes,
      yes: l10n.commonRemove,
    );
    if (!ok || !await _pinFirst()) return;
    _lock.inDecoy
        ? await _lock.clearInnerDecoyPin()
        : await _host.removeDecoy();
  }

  // inside the vault, the hidden chats' own choices: setup is done on first
  // start and never replaced from outside
  Future<void> _hiddenRow() async {
    if (!_lock.inVault) return;
    final r = await showChangeOrRemoveSheet(
      context,
      title: l10n.pinsHiddenChats,
      line: l10n.pinsHiddenLine,
      change: l10n.pinsChangeHiddenPin,
      more: l10n.pinsHideMoreChats,
      remove: l10n.pinsRemoveHiddenChats,
    );
    if (!mounted || r == null) return;
    if (r == 'change') return _flow(PinFlow.vault, change: true);
    if (r == 'more') {
      HapticFeedback.selectionClick();
      await Navigator.of(context).push(
        haloRoute(
          HidePickerScreen(
            chats: _host.hideable(),
            onHide: (people, groups) =>
                _host.hideChats(people: people, groups: groups),
          ),
        ),
      );
      return;
    }
    final ok = await showConfirmSheet(
      context,
      title: l10n.pinsRemoveHiddenTitle,
      line: l10n.pinsRemoveHiddenLine,
      yes: l10n.pinsRemoveHiddenChats,
    );
    if (ok) await _removeHidden();
  }

  // every hidden chat back in the chat list, and the pin opens nothing
  Future<void> _removeHidden() async {
    HapticFeedback.mediumImpact();
    await _host.removeVault();
  }

  @override
  Widget build(BuildContext context) {
    return Scaffold(
      backgroundColor: HaloColors.surface,
      appBar: AppBar(
        backgroundColor: HaloColors.surface,
        elevation: 0,
        iconTheme: IconThemeData(color: HaloColors.text2),
        title: Text(
          l10n.pinsAppLock,
          style: HaloType.serif(size: 18, italic: true, color: HaloColors.text),
        ),
      ),
      body: DeskPage(
        child: AnimatedBuilder(
          animation: Listenable.merge([_lock, _host.changes]),
          builder: (context, _) {
            final on = _lock.lockOn;
            final wipe = _lock.panicEnabled;
            final decoy = _decoyOn;
            final vault = _lock.inVault;
            final keyLine = _lock.keyLine;
            return ListView(
              padding: const EdgeInsets.fromLTRB(20, 8, 20, 40),
              children: staggerAll([
                // the same card on every phone that had pins before the
                // update, the decoy's side alike, whatever pins are set
                Unfold(
                  open: _lock.updateCard,
                  child: _lock.updateCard
                      ? Padding(
                          key: const ValueKey('card'),
                          padding: const EdgeInsets.only(bottom: 16),
                          child: _UpdateCard(
                            onType: _typePins,
                            onDone: _cardDone,
                          ),
                        )
                      : const SizedBox(
                          key: ValueKey('no card'),
                          width: double.infinity,
                        ),
                ),
                _PinCard(
                  name: l10n.pinsYourPin,
                  state: on ? l10n.commonOn : l10n.commonOff,
                  stateColor: on ? HaloColors.green : HaloColors.text,
                  outcome: l10n.pinsOpensKryfoFourDigits,
                  primary: on ? l10n.pinsChangePin : l10n.pinsSetAPin,
                  onPrimary: () async {
                    // a change asks for the pin there is first, as the
                    // advanced flows do
                    await Navigator.of(
                      context,
                    ).push(haloRoute(LockSetupScreen(lock: _lock, check: on)));
                  },
                  secondary: null,
                  onSecondary: null,
                  extra: on && _lock.fingerOffered
                      ? _Toggle(
                          label: l10n.pinsUnlockWithFingerprint,
                          on: _fingerTo ?? _lock.biometric,
                          onTap: _flipFinger,
                        )
                      : on && _lock.fingerToDecoy
                      ? _Toggle(
                          label: l10n.pinsUnlockWithFingerprint,
                          on: false,
                          line: l10n.pinsFingerOpensDecoy,
                        )
                      : null,
                ),
                Unfold(
                  open: on && keyLine != null,
                  child: on && keyLine != null
                      ? _KeyLine(key: const ValueKey('key'), line: keyLine)
                      : const SizedBox(
                          key: ValueKey('no key'),
                          width: double.infinity,
                        ),
                ),
                const SizedBox(height: 22),
                _Advanced(
                  open: _open,
                  onToggle: () {
                    HapticFeedback.selectionClick();
                    setState(() => _open = !_open);
                  },
                  children: [
                    _ExtraRow(
                      icon: Icons.local_fire_department_outlined,
                      tint: HaloColors.rose,
                      name: l10n.pinsWipePin,
                      line: l10n.pinsWipeLineShown,
                      state: !on
                          ? l10n.pinsNeedsAPinFirst
                          : wipe
                          ? l10n.pinsSet
                          : l10n.commonOff,
                      stateColor: on && wipe
                          ? HaloColors.rose
                          : HaloColors.text,
                      onTap: on ? _wipeRow : null,
                    ),
                    if (_host.decoyAndVault)
                      _ExtraRow(
                        icon: Icons.theater_comedy_outlined,
                        tint: HaloColors.amber,
                        name: l10n.pinsDecoyPin,
                        line: l10n.pinsDecoyLine,
                        state: !on
                            ? l10n.pinsNeedsAPinFirst
                            : decoy
                            ? l10n.pinsSet
                            : l10n.commonOff,
                        stateColor: on && decoy
                            ? HaloColors.amber
                            : HaloColors.text,
                        onTap: on ? _decoyRow : null,
                      ),
                    // hidden chats show only from inside: setup is done on
                    // first start and never replaced or set from outside
                    if (_host.decoyAndVault && vault)
                      _ExtraRow(
                        icon: Icons.archive_outlined,
                        tint: HaloColors.violet,
                        name: l10n.onboardingProtectionHeadline,
                        line: l10n.pinsHiddenLine,
                        state: l10n.pinsSet,
                        stateColor: HaloColors.violet,
                        onTap: on ? _hiddenRow : null,
                      ),
                    if (_host.decoyAndVault && vault && Platform.isAndroid)
                      _ExtraRow(
                        icon: Icons.nfc,
                        tint: HaloColors.violet,
                        name: l10n.pinsNfcTitle,
                        line: l10n.pinsNfcSubtitle,
                        state: _lock.hasNfcVaultSlots
                            ? l10n.pinsNfcKeyCount(_lock.vaultNfc.fidoSlots.length)
                            : l10n.commonOff,
                        stateColor: _lock.hasNfcVaultSlots
                            ? HaloColors.violet
                            : HaloColors.text,
                        onTap: on ? _nfcRow : null,
                      ),
                    if (_host.decoyAndVault)
                      _HowRow(
                        onTap: () =>
                            _showHow(context, finger: _lock.bioSupported),
                      ),
                  ],
                ),
              ]),
            );
          },
        ),
      ),
    );
  }
}

// the security update, until Done: other pins typed once move under the
// phone's pin key. worded so it says nothing of which pins are set
class _UpdateCard extends StatelessWidget {
  const _UpdateCard({required this.onType, required this.onDone});
  final VoidCallback onType;
  final VoidCallback onDone;

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.fromLTRB(16, 16, 16, 12),
      decoration: BoxDecoration(
        color: HaloColors.surface2,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: HaloColors.amber.withValues(alpha: 0.35)),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Container(
                width: 34,
                height: 34,
                decoration: BoxDecoration(
                  color: HaloColors.amber.withValues(alpha: 0.12),
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Icon(
                  Icons.verified_user_outlined,
                  size: 18,
                  color: HaloColors.amber,
                ),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      l10n.cardTitle,
                      style: HaloType.sans(
                        size: 15,
                        weight: FontWeight.w600,
                        color: HaloColors.text,
                      ),
                    ),
                    const SizedBox(height: 3),
                    Text(
                      l10n.cardLine,
                      style: HaloType.sans(
                        size: 12.5,
                        color: HaloColors.text,
                        height: 1.4,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
          const SizedBox(height: 12),
          Wrap(
            alignment: WrapAlignment.end,
            spacing: 8,
            runSpacing: 4,
            children: [
              _CardButton(label: l10n.commonDone, onTap: onDone),
              _CardButton(label: l10n.cardType, onTap: onType, strong: true),
            ],
          ),
        ],
      ),
    );
  }
}

class _CardButton extends StatelessWidget {
  const _CardButton({
    required this.label,
    required this.onTap,
    this.strong = false,
  });
  final String label;
  final VoidCallback onTap;
  final bool strong;

  @override
  Widget build(BuildContext context) => Semantics(
    button: true,
    child: PressScale(
      onTap: onTap,
      haptic: false,
      child: Container(
        constraints: const BoxConstraints(minHeight: 40),
        padding: const EdgeInsets.symmetric(horizontal: 14, vertical: 9),
        decoration: BoxDecoration(
          color: strong
              ? HaloColors.amber.withValues(alpha: 0.16)
              : Colors.transparent,
          borderRadius: BorderRadius.circular(999),
        ),
        child: Text(
          label,
          style: HaloType.sans(
            size: 13.5,
            weight: FontWeight.w600,
            color: strong ? HaloColors.amberText : HaloColors.text,
          ),
        ),
      ),
    ),
  );
}

// what the phone's pin key means here, from the phone's state alone: the
// same on every side
class _KeyLine extends StatelessWidget {
  const _KeyLine({super.key, required this.line});
  final KeyLine line;

  @override
  Widget build(BuildContext context) {
    final words = [
      line.unlocked ? l10n.keyLineUnlocked : l10n.keyLine,
      if (!line.screenLock) l10n.keyLineScreenLock,
    ].join(' ');
    return Padding(
      padding: const EdgeInsetsDirectional.fromSTEB(6, 14, 6, 0),
      child: Row(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Padding(
            padding: const EdgeInsets.only(top: 1),
            child: Icon(
              Icons.phonelink_lock_outlined,
              size: 16,
              color: HaloColors.amber,
            ),
          ),
          const SizedBox(width: 10),
          Expanded(
            child: Text(
              words,
              style: HaloType.sans(
                size: 12.5,
                color: HaloColors.text,
                height: 1.45,
              ),
            ),
          ),
        ],
      ),
    );
  }
}

// a header that opens to the rows under it. the rows grow in with the
// height; with reduced motion they show at once
class _Advanced extends StatelessWidget {
  const _Advanced({
    required this.open,
    required this.onToggle,
    required this.children,
  });
  final bool open;
  final VoidCallback onToggle;
  final List<Widget> children;

  @override
  Widget build(BuildContext context) {
    final still = MediaQuery.of(context).disableAnimations;
    final d = still ? Duration.zero : const Duration(milliseconds: 260);
    return Container(
      decoration: BoxDecoration(
        color: HaloColors.surface2,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: HaloColors.line),
      ),
      child: Column(
        children: [
          Semantics(
            button: true,
            expanded: open,
            // the toggle clicks on its own
            child: PressScale(
              scale: 0.98,
              haptic: false,
              onTap: onToggle,
              child: Padding(
                padding: const EdgeInsetsDirectional.fromSTEB(16, 14, 12, 14),
                child: Row(
                  children: [
                    Icon(
                      Icons.shield_outlined,
                      size: 20,
                      color: HaloColors.amber,
                    ),
                    const SizedBox(width: 12),
                    Expanded(
                      child: Column(
                        crossAxisAlignment: CrossAxisAlignment.start,
                        children: [
                          Text(
                            l10n.pinsAdvanced,
                            style: HaloType.sans(
                              size: 15,
                              weight: FontWeight.w600,
                              color: HaloColors.text,
                            ),
                          ),
                          const SizedBox(height: 2),
                          Text(
                            l10n.pinsAdvancedLineShown,
                            style: HaloType.sans(
                              size: 12.5,
                              color: HaloColors.text,
                            ),
                          ),
                        ],
                      ),
                    ),
                    AnimatedRotation(
                      turns: open ? 0.5 : 0,
                      duration: d,
                      curve: Curves.easeOutCubic,
                      child: Icon(
                        Icons.expand_more_rounded,
                        color: HaloColors.text2,
                      ),
                    ),
                  ],
                ),
              ),
            ),
          ),
          Unfold(
            open: open,
            child: Column(
              children: [
                Container(height: 0.5, color: HaloColors.line),
                ...children,
              ],
            ),
          ),
        ],
      ),
    );
  }
}

class _ExtraRow extends StatelessWidget {
  const _ExtraRow({
    required this.icon,
    required this.tint,
    required this.name,
    required this.line,
    required this.state,
    required this.stateColor,
    required this.onTap,
  });
  final IconData icon;
  final Color tint;
  final String name;
  final String line;
  final String state;
  final Color stateColor;
  final VoidCallback? onTap;

  @override
  Widget build(BuildContext context) {
    return Semantics(
      button: true,
      enabled: onTap != null,
      child: PressScale(
        onTap: onTap,
        scale: 0.98,
        child: Padding(
          padding: const EdgeInsets.fromLTRB(16, 14, 16, 14),
          child: Row(
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              Container(
                width: 34,
                height: 34,
                decoration: BoxDecoration(
                  color: tint.withValues(alpha: 0.12),
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Icon(icon, size: 18, color: tint),
              ),
              const SizedBox(width: 12),
              Expanded(
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Row(
                      children: [
                        Expanded(
                          child: Text(
                            name,
                            style: HaloType.sans(
                              size: 14.5,
                              weight: FontWeight.w600,
                              color: HaloColors.text,
                            ),
                          ),
                        ),
                        RiseSwap(
                          alignment: AlignmentDirectional.centerEnd,
                          child: Text(
                            state,
                            key: ValueKey(state),
                            style: HaloType.mono(
                              size: 10,
                              color: stateColor,
                              weight: FontWeight.w600,
                              letter: 0.1,
                            ),
                          ),
                        ),
                      ],
                    ),
                    const SizedBox(height: 3),
                    Text(
                      line,
                      style: HaloType.sans(
                        size: 12.5,
                        color: HaloColors.text,
                        height: 1.4,
                      ),
                    ),
                  ],
                ),
              ),
            ],
          ),
        ),
      ),
    );
  }
}

class _HowRow extends StatelessWidget {
  const _HowRow({required this.onTap});
  final VoidCallback onTap;
  @override
  Widget build(BuildContext context) => Semantics(
    button: true,
    child: PressScale(
      onTap: onTap,
      child: Padding(
        padding: const EdgeInsets.fromLTRB(16, 4, 16, 16),
        child: Row(
          children: [
            Icon(Icons.info_outline_rounded, size: 17, color: HaloColors.amber),
            const SizedBox(width: 8),
            Flexible(
              child: Text(
                l10n.pinsHowThisWorks,
                style: HaloType.sans(size: 13.5, color: HaloColors.amberText),
              ),
            ),
          ],
        ),
      ),
    ),
  );
}

// what the extra pins do, what they do not, and the law. the finger line
// only on a phone that has one. the same sheet in every app, the decoy's
// included
void _showHow(BuildContext context, {required bool finger}) {
  HapticFeedback.selectionClick();
  showHaloSheet<void>(
    context,
    // the sheet scrolls as one, so nothing in it scrolls on its own
    builder: (ctx) => SafeArea(
      child: Padding(
        padding: const EdgeInsets.fromLTRB(20, 0, 20, 20),
        child: Column(
          mainAxisSize: MainAxisSize.min,
          crossAxisAlignment: CrossAxisAlignment.start,
          children: [
            const SheetHandle(),
            const SizedBox(height: 12),
            Text(
              l10n.pinsHowThisWorks,
              style: HaloType.serif(size: 22, color: HaloColors.text),
            ),
            const SizedBox(height: 16),
            for (final (icon, tint, line) in [
              (
                Icons.local_fire_department_outlined,
                HaloColors.rose,
                l10n.howWipe,
              ),
              (Icons.theater_comedy_outlined, HaloColors.amber, l10n.howDecoy),
              (
                Icons.visibility_off_outlined,
                HaloColors.violet,
                l10n.howVaultShown,
              ),
              if (finger)
                (Icons.fingerprint, HaloColors.amber, l10n.flowDecoyFinger),
              (Icons.dialpad_outlined, HaloColors.amber, l10n.flowDecoyDigits),
              (Icons.gavel_outlined, HaloColors.text2, l10n.flowLawShown),
            ]) ...[
              Row(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Padding(
                    padding: const EdgeInsets.only(top: 1),
                    child: Icon(icon, size: 18, color: tint),
                  ),
                  const SizedBox(width: 12),
                  Expanded(
                    child: Text(
                      line,
                      style: HaloType.sans(
                        size: 13.5,
                        color: HaloColors.text,
                        height: 1.45,
                      ),
                    ),
                  ),
                ],
              ),
              const SizedBox(height: 14),
            ],
          ],
        ),
      ),
    ),
  );
}

class _PinCard extends StatelessWidget {
  final String name;
  final String state;
  final Color stateColor;
  final String outcome;
  final String primary;
  final VoidCallback? onPrimary;
  final String? secondary;
  final VoidCallback? onSecondary;
  final Widget? extra;
  const _PinCard({
    required this.name,
    required this.state,
    required this.stateColor,
    required this.outcome,
    required this.primary,
    required this.onPrimary,
    this.secondary,
    this.onSecondary,
    this.extra,
  });

  @override
  Widget build(BuildContext context) {
    return Container(
      padding: const EdgeInsets.fromLTRB(16, 14, 16, 16),
      decoration: BoxDecoration(
        color: HaloColors.surface2,
        borderRadius: BorderRadius.circular(16),
        border: Border.all(color: HaloColors.line),
      ),
      child: Column(
        crossAxisAlignment: CrossAxisAlignment.start,
        children: [
          Row(
            children: [
              Expanded(
                child: Text(
                  name,
                  style: HaloType.serif(size: 20, color: HaloColors.text),
                ),
              ),
              RiseSwap(
                alignment: AlignmentDirectional.centerEnd,
                child: Text(
                  state,
                  key: ValueKey(state),
                  style: HaloType.mono(
                    size: 10,
                    color: stateColor,
                    weight: FontWeight.w600,
                    letter: 0.1,
                  ),
                ),
              ),
            ],
          ),
          const SizedBox(height: 8),
          Text(
            outcome,
            style: HaloType.sans(
              size: 12.5,
              color: HaloColors.text,
              height: 1.45,
            ),
          ),
          // what the lock adds when it is on grows in, and folds away
          Unfold(
            open: extra != null,
            child: Padding(
              padding: const EdgeInsets.only(top: 12),
              child: extra ?? const SizedBox(width: double.infinity),
            ),
          ),
          const SizedBox(height: 14),
          Row(
            children: [
              Expanded(
                child: HaloPrimaryButton(label: primary, onTap: onPrimary),
              ),
              // a long word at a large font wraps here rather than
              // pushing past the card
              Flexible(
                child: EaseSize(
                  child: FadeSwap(
                    child: secondary == null
                        ? const SizedBox(key: ValueKey('none'), height: 46)
                        : Padding(
                            key: ValueKey(secondary),
                            padding: const EdgeInsetsDirectional.only(start: 8),
                            child: PressScale(
                              scale: 0.97,
                              onTap: onSecondary,
                              child: Container(
                                constraints: const BoxConstraints(
                                  minHeight: 46,
                                ),
                                padding: const EdgeInsets.symmetric(
                                  horizontal: 16,
                                  vertical: 6,
                                ),
                                alignment: Alignment.center,
                                decoration: BoxDecoration(
                                  borderRadius: BorderRadius.circular(13),
                                  border: Border.all(color: HaloColors.line),
                                ),
                                child: Text(
                                  secondary!,
                                  textAlign: TextAlign.center,
                                  style: HaloType.sans(
                                    size: 14,
                                    color: HaloColors.roseText,
                                  ),
                                ),
                              ),
                            ),
                          ),
                  ),
                ),
              ),
            ],
          ),
        ],
      ),
    );
  }
}

// an on or off row is a switch, as in settings: the row and the switch
// each flip it
// [onTap] null: the switch cannot be used here, and [line] says why
class _Toggle extends StatelessWidget {
  final String label;
  final bool on;
  final VoidCallback? onTap;
  final String? line;
  const _Toggle({required this.label, required this.on, this.onTap, this.line});
  @override
  Widget build(BuildContext context) {
    final tap = onTap;
    final why = line;
    return MergeSemantics(
      child: GestureDetector(
        onTap: tap,
        behavior: HitTestBehavior.opaque,
        excludeFromSemantics: true,
        child: Row(
          children: [
            Icon(
              Icons.fingerprint,
              size: 18,
              color: tap == null ? HaloColors.text2 : HaloColors.amber,
            ),
            const SizedBox(width: 10),
            Expanded(
              child: Column(
                crossAxisAlignment: CrossAxisAlignment.start,
                children: [
                  Text(
                    label,
                    style: HaloType.sans(size: 13.5, color: HaloColors.text),
                  ),
                  if (why != null) ...[
                    const SizedBox(height: 2),
                    Text(
                      why,
                      style: HaloType.sans(
                        size: 12,
                        color: HaloColors.text,
                        height: 1.35,
                      ),
                    ),
                  ],
                ],
              ),
            ),
            const SizedBox(width: 8),
            HaloSwitch(value: on, onChanged: tap == null ? null : (_) => tap()),
          ],
        ),
      ),
    );
  }
}

extension on _PinsScreenState {
  Future<void> _nfcRow() async {
    final vaultKey = _lock.openVaultKey;
    if (vaultKey == null || vaultKey.isEmpty) return;
    await showModalBottomSheet<void>(
      context: context,
      isScrollControlled: true,
      backgroundColor: Colors.transparent,
      builder: (_) => _VaultNfcSheet(lock: _lock, vaultKey: vaultKey),
    );
  }
}

class _VaultNfcSheet extends StatefulWidget {
  const _VaultNfcSheet({required this.lock, required this.vaultKey});
  final LockState lock;
  final String vaultKey;

  @override
  State<_VaultNfcSheet> createState() => _VaultNfcSheetState();
}

class _VaultNfcSheetState extends State<_VaultNfcSheet> {
  bool _supported = true;
  bool _enabled = true;
  bool _enrolling = false;
  bool _enrollingNdef = false;
  String? _status;
  String? _newRecovery;
  StreamSubscription<NfcFidoEvent>? _sub;

  @override
  void initState() {
    super.initState();
    unawaited(_checkNfc());
  }

  Future<void> _checkNfc() async {
    final info = await PlatformNfcFido.instance.isAvailable();
    if (!mounted) return;
    setState(() {
      _supported = info.supported;
      _enabled = info.enabled;
    });
  }

  @override
  void dispose() {
    _sub?.cancel();
    unawaited(PlatformNfcFido.instance.stop());
    super.dispose();
  }

  Future<String?> _askPin(
    String title, {
    String? hint,
    TextInputType keyboard = TextInputType.number,
  }) async {
    final c = TextEditingController();
    final res = await showDialog<String>(
      context: context,
      builder: (ctx) => AlertDialog(
        backgroundColor: HaloColors.surface2,
        title: Text(title, style: HaloType.sans(size: 16, color: HaloColors.text)),
        content: TextField(
          controller: c,
          obscureText: true,
          autofocus: true,
          keyboardType: keyboard,
          style: HaloType.sans(size: 16, color: HaloColors.text),
          decoration: InputDecoration(hintText: hint ?? l10n.pinsNfcVaultPinHint),
        ),
        actions: [
          TextButton(
            onPressed: () => Navigator.pop(ctx),
            child: Text(l10n.commonCancel),
          ),
          TextButton(
            onPressed: () => Navigator.pop(ctx, c.text),
            child: const Text('OK'),
          ),
        ],
      ),
    );
    c.dispose();
    return res;
  }

  String _enrollErrorMessage(String? code) => switch (code) {
    'ctap_49' => l10n.pinsNfcPinInvalid,
    'ctap_50' || 'ctap_51' => l10n.pinsNfcPinBlocked,
    'not_ndef' => l10n.pinsNfcNotNdef,
    'ndef_readonly' => l10n.pinsNfcReadOnly,
    'ndef_too_small' => l10n.pinsNfcTooSmall,
    _ => l10n.pinsNfcError(code ?? 'tap failed'),
  };

  Future<void> _enrollKey() async {
    final cfg = widget.lock.vaultNfc;
    String? pin;
    if (cfg.mode == NfcUnlockMode.pinAndTap) {
      pin = await _askPin(l10n.pinsNfcAskPinTitle);
      if (pin == null || pin.isEmpty) return;
    }
    final saltHex = cfg.fidoSlots.firstOrNull?.saltHex ??
        VaultSlotCrypto.randomHex(32);
    final userIdHex = VaultSlotCrypto.randomHex(16);
    await _armEnroll(
      userIdHex: userIdHex,
      saltHex: saltHex,
      vaultPin: pin,
    );
  }

  Future<void> _armEnroll({
    required String userIdHex,
    required String saltHex,
    String? vaultPin,
    String? fidoPin,
  }) async {
    await _sub?.cancel();
    _sub = PlatformNfcFido.instance.events.listen((ev) async {
      if (!mounted) return;
      await PlatformNfcFido.instance.stop();
      await _sub?.cancel();
      _sub = null;
      if (!ev.ok && ev.error == 'pin_required') {
        final keyPin = await _askPin(
          l10n.pinsNfcAskFidoPinTitle,
          hint: l10n.pinsNfcFidoPinHint,
          keyboard: TextInputType.visiblePassword,
        );
        if (!mounted) return;
        if (keyPin == null || keyPin.isEmpty) {
          setState(() {
            _enrolling = false;
            _status = null;
          });
          return;
        }
        await _armEnroll(
          userIdHex: userIdHex,
          saltHex: saltHex,
          vaultPin: vaultPin,
          fidoPin: keyPin,
        );
        return;
      }
      if (!ev.ok || ev.credentialId == null || ev.publicKey == null) {
        setState(() {
          _enrolling = false;
          _status = _enrollErrorMessage(ev.error);
        });
        return;
      }
      final secretHex = ev.secret ?? '';
      if (secretHex.isEmpty) {
        setState(() {
          _enrolling = false;
          _status = l10n.pinsNfcNoHmacSecret;
        });
        return;
      }
      final cfg = widget.lock.vaultNfc;
      final nextIndex = cfg.fidoSlots.length + 1;
      final slot = VaultSlotCrypto.wrapFidoSlot(
        id: VaultSlotCrypto.randomHex(8),
        label: 'NFC #$nextIndex',
        credentialId: ev.credentialId!,
        publicKey: ev.publicKey!,
        hmacSecret: ev.hmacSecret,
        saltHex: saltHex,
        secretHex: secretHex,
        vaultKeyHex: widget.vaultKey,
        pin: vaultPin,
      );
      await widget.lock.saveVaultNfcConfig(
        cfg.copyWith(slots: [...cfg.slots, slot]),
      );
      if (!mounted) return;
      setState(() {
        _enrolling = false;
        _status = l10n.pinsNfcEnrolled(slot.label);
      });
    });

    final started = await PlatformNfcFido.instance.startEnroll(
      userIdHex: userIdHex,
      saltHex: saltHex,
      fidoPin: fidoPin,
    );
    if (!mounted) return;
    setState(() {
      _enrolling = started;
      _enrollingNdef = false;
      _status = started ? l10n.pinsNfcTapNow : l10n.pinsNfcUnavailable;
    });
  }

  Future<void> _enrollNdef() async {
    final cfg = widget.lock.vaultNfc;
    String? pin;
    if (cfg.mode == NfcUnlockMode.pinAndTap) {
      pin = await _askPin(l10n.pinsNfcAskPinTitle);
      if (pin == null || pin.isEmpty) return;
    }
    await _sub?.cancel();
    _sub = PlatformNfcFido.instance.events.listen((ev) async {
      if (!mounted) return;
      await PlatformNfcFido.instance.stop();
      await _sub?.cancel();
      _sub = null;
      if (!ev.ok || ev.credentialId == null || ev.secret == null) {
        setState(() {
          _enrolling = false;
          _enrollingNdef = false;
          _status = _enrollErrorMessage(ev.error);
        });
        return;
      }
      final currentCfg = widget.lock.vaultNfc;
      final nextIndex = currentCfg.fidoSlots.length + 1;
      final slot = VaultSlotCrypto.wrapNdefSlot(
        id: VaultSlotCrypto.randomHex(8),
        label: 'NFC Tag #$nextIndex',
        credentialId: ev.credentialId!,
        secretHex: ev.secret!,
        vaultKeyHex: widget.vaultKey,
        pin: pin,
      );
      await widget.lock.saveVaultNfcConfig(
        currentCfg.copyWith(slots: [...currentCfg.slots, slot]),
      );
      if (!mounted) return;
      setState(() {
        _enrolling = false;
        _enrollingNdef = false;
        _status = l10n.pinsNfcEnrolled(slot.label);
      });
    });

    final started = await PlatformNfcFido.instance.startNdefEnroll();
    if (!mounted) return;
    setState(() {
      _enrolling = started;
      _enrollingNdef = started;
      _status = started ? l10n.pinsNfcTapTagNow : l10n.pinsNfcUnavailable;
    });
  }

  Future<void> _addRecovery() async {
    final cfg = widget.lock.vaultNfc;
    final recHex = VaultSlotCrypto.randomHex(32);
    final slot = VaultSlotCrypto.wrapRecoverySlot(
      id: VaultSlotCrypto.randomHex(8),
      label: 'Recovery #${cfg.recoverySlots.length + 1}',
      recoveryKeyHex: recHex,
      vaultKeyHex: widget.vaultKey,
    );
    await widget.lock.saveVaultNfcConfig(
      cfg.copyWith(slots: [...cfg.slots, slot]),
    );
    if (!mounted) return;
    setState(() {
      _newRecovery = recHex;
      _status = l10n.pinsNfcSaveRecovery;
    });
  }

  @override
  Widget build(BuildContext context) {
    final cfg = widget.lock.vaultNfc;
    return Container(
      decoration: BoxDecoration(
        color: HaloColors.surface,
        borderRadius: const BorderRadius.vertical(top: Radius.circular(20)),
      ),
      child: SingleChildScrollView(
        padding: const EdgeInsets.fromLTRB(20, 8, 20, 28),
        child: Column(
          crossAxisAlignment: CrossAxisAlignment.start,
          mainAxisSize: MainAxisSize.min,
          children: [
            const Center(child: SheetHandle()),
            const SizedBox(height: 14),
            Text(
              l10n.pinsNfcSheetTitle,
              style: HaloType.sans(size: 18, color: HaloColors.text),
            ),
            const SizedBox(height: 6),
            Text(
              !_supported
                  ? l10n.pinsNfcUnsupported
                  : !_enabled
                  ? l10n.pinsNfcDisabled
                  : l10n.pinsNfcLead,
              style: HaloType.sans(size: 13, color: HaloColors.text2),
            ),
            const SizedBox(height: 16),
            Row(
              children: [
                Expanded(
                  child: ChoiceChip(
                    label: Text(l10n.pinsNfcModePinAndTap),
                    selected: cfg.mode == NfcUnlockMode.pinAndTap,
                    onSelected: (_) async {
                      await widget.lock.saveVaultNfcConfig(
                        cfg.copyWith(
                          mode: NfcUnlockMode.pinAndTap,
                          pinFallbackDisabled: false,
                        ),
                      );
                      if (mounted) setState(() {});
                    },
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: ChoiceChip(
                    label: Text(l10n.pinsNfcModeTapOnly),
                    selected: cfg.mode == NfcUnlockMode.tapOnly,
                    onSelected: (_) async {
                      await widget.lock.saveVaultNfcConfig(
                        cfg.copyWith(mode: NfcUnlockMode.tapOnly),
                      );
                      if (mounted) setState(() {});
                    },
                  ),
                ),
              ],
            ),
            if (cfg.mode == NfcUnlockMode.tapOnly) ...[
              const SizedBox(height: 10),
              _Toggle(
                label: l10n.pinsNfcDisablePinFallback,
                line: l10n.pinsNfcDisablePinFallbackLine,
                on: cfg.pinFallbackDisabled,
                onTap: () async {
                  await widget.lock.saveVaultNfcConfig(
                    cfg.copyWith(pinFallbackDisabled: !cfg.pinFallbackDisabled),
                  );
                  if (mounted) setState(() {});
                },
              ),
            ],
            const SizedBox(height: 12),
            if (_status != null)
              Padding(
                padding: const EdgeInsets.only(bottom: 10),
                child: Text(
                  _status!,
                  style: HaloType.sans(size: 13, color: HaloColors.violet),
                ),
              ),
            if (_newRecovery != null) ...[
              Container(
                padding: const EdgeInsets.all(12),
                decoration: BoxDecoration(
                  color: HaloColors.surface2,
                  borderRadius: BorderRadius.circular(10),
                ),
                child: Column(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    SelectableText(
                      _newRecovery!,
                      style: HaloType.mono(size: 12, color: HaloColors.text),
                    ),
                    const SizedBox(height: 6),
                    TextButton(
                      onPressed: () {
                        Clipboard.setData(ClipboardData(text: _newRecovery!));
                      },
                      child: Text(l10n.commonCopy),
                    ),
                  ],
                ),
              ),
              const SizedBox(height: 12),
            ],
            for (final s in cfg.slots)
              ListTile(
                dense: true,
                contentPadding: EdgeInsets.zero,
                leading: Icon(
                  s.isRecovery ? Icons.key_outlined : Icons.nfc,
                  color: HaloColors.violet,
                ),
                title: Text(
                  s.label,
                  style: HaloType.sans(size: 14, color: HaloColors.text),
                ),
                subtitle: Text(
                  s.isRecovery
                      ? l10n.pinsNfcRecoverySlot
                      : s.isNdef
                      ? l10n.pinsNfcTagSlot
                      : (s.hmacSecret ? 'FIDO2 hmac-secret' : 'FIDO2'),
                  style: HaloType.sans(size: 12, color: HaloColors.text2),
                ),
                trailing: IconButton(
                  icon: Icon(Icons.delete_outline, color: HaloColors.rose),
                  onPressed: () async {
                    final next = cfg.slots.where((x) => x.id != s.id).toList();
                    await widget.lock.saveVaultNfcConfig(
                      cfg.copyWith(slots: next),
                    );
                    if (mounted) setState(() {});
                  },
                ),
              ),
            if (cfg.fidoSlots.any((s) => s.isNdef)) ...[
              const SizedBox(height: 8),
              Text(
                l10n.pinsNfcTagWarning,
                style: HaloType.sans(size: 12, color: HaloColors.text2),
              ),
            ],
            const SizedBox(height: 12),
            Row(
              children: [
                Expanded(
                  child: FilledButton(
                    onPressed: _enrolling || !_supported || !_enabled
                        ? null
                        : _enrollKey,
                    child: Text(
                      _enrolling && !_enrollingNdef
                          ? l10n.pinsNfcWaitingTap
                          : l10n.pinsNfcAddKey,
                    ),
                  ),
                ),
                const SizedBox(width: 8),
                Expanded(
                  child: OutlinedButton(
                    onPressed: _enrolling || !_supported || !_enabled
                        ? null
                        : _enrollNdef,
                    child: Text(
                      _enrolling && _enrollingNdef
                          ? l10n.pinsNfcWaitingTap
                          : l10n.pinsNfcAddTag,
                    ),
                  ),
                ),
              ],
            ),
            const SizedBox(height: 8),
            SizedBox(
              width: double.infinity,
              child: OutlinedButton(
                onPressed: _addRecovery,
                child: Text(l10n.pinsNfcAddRecovery),
              ),
            ),
          ],
        ),
      ),
    );
  }
}
