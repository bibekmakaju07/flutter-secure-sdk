import 'package:flutter/widgets.dart';

/// Wrap sensitive content above the Navigator. On background, discard the
/// protected subtree. Only a new successful bank authorization restores it.
final class BankingLock extends StatefulWidget {
  /// [locked] receives a callback to begin the bank's authentication flow.
  const BankingLock({
    super.key,
    required this.authorize,
    required this.locked,
    required this.child,
  });

  /// Authenticate the user and validate a server session.
  final Future<bool> Function() authorize;

  /// Opaque replacement for private content.
  final Widget Function(BuildContext, VoidCallback) locked;

  /// Active banking UI.
  final Widget child;

  @override
  State<BankingLock> createState() => _LockState();
}

class _LockState extends State<BankingLock> with WidgetsBindingObserver {
  bool _authorized = false;
  bool _busy = false;
  int _generation = 0;
  AppLifecycleState? _state;

  @override
  void initState() {
    super.initState();
    _state = WidgetsBinding.instance.lifecycleState;
    WidgetsBinding.instance.addObserver(this);
  }

  @override
  void dispose() {
    WidgetsBinding.instance.removeObserver(this);
    super.dispose();
  }

  @override
  void didChangeAppLifecycleState(AppLifecycleState state) {
    setState(() {
      _state = state;
      if (state != AppLifecycleState.resumed && state != AppLifecycleState.inactive) {
        _generation++;
        _authorized = false;
      }
    });
  }

  Future<void> _unlock() async {
    if (_busy || _state != AppLifecycleState.resumed) return;
    _busy = true;
    final attempt = _generation;
    try {
      final accepted = await widget.authorize();
      if (mounted && _generation == attempt && accepted) {
        setState(() => _authorized = true);
      }
    } on Exception {
      // Remain locked. The host owns customer-facing recovery.
    } finally {
      _busy = false;
    }
  }

  @override
  Widget build(BuildContext context) {
    if (_state != AppLifecycleState.resumed) {
      return const ColoredBox(color: Color(0xff000000), child: SizedBox.expand());
    }
    return _authorized ? widget.child : widget.locked(context, _unlock);
  }
}
