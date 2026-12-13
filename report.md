# Intent usage report

Linked 1 of 94 detected reads across 1 scanned exported activity or alias.

[Evidence JSON](intent-usage.json) contains full read sites, value paths, analysis gaps, and model observations.

## `com.example.deeplinkwebview.WebViewActivity`

### `Intent.getData()`

```text
Launch · WebViewActivity.onCreate(Bundle)
└─ WebViewActivity.handleDeepLink(Intent) reads Intent.getData() [classes3.dex@3]
   ├─ Compare tracked value with zero or null [flow:3]
   ├─ Uri.getQueryParameter(String) [receiver, tracked return, flow:4]
   ├─ Uses tracked value (check-cast) [flow:8]
   ├─ Compare tracked value with zero or null [flow:9]
   ├─ StringsKt__StringsJVMKt.isBlank(CharSequence) [arg 1, flow:10]
   │  ├─ Intrinsics.checkNotNullParameter(Object, String) [arg 1, flow:14]
   │  │  └─ Compare tracked value with zero or null [flow:38]
   │  └─ StringsKt__StringsKt.getIndices(CharSequence) [arg 1, flow:17]
   │     └─ Intrinsics.checkNotNullParameter(Object, String) [arg 1, flow:39] (continuation shown above)
   ├─ WebViewActivity.isValidHttpUrl(String) [arg 1, flow:11]
   │  ├─ Uri.parse(String) [arg 1, tracked return, flow:20]
   │  ├─ Compare tracked value with zero or null [flow:23]
   │  ├─ Uri.getScheme() [receiver, tracked return, flow:24]
   │  ├─ Intrinsics.areEqual(Object, Object) [arg 1, flow:27]
   │  │  ├─ Compare tracked value with zero or null [flow:42]
   │  │  └─ Object.equals(Object) [receiver, external method, flow:43]
   │  ├─ Uri.getScheme() [receiver, tracked return, flow:28]
   │  ├─ Intrinsics.areEqual(Object, Object) [arg 1, flow:31] (continuation shown above)
   │  ├─ Uri.getHost() [receiver, tracked return, flow:32]
   │  ├─ Uses tracked value (check-cast) [flow:35]
   │  ├─ Compare tracked value with zero or null [flow:36]
   │  └─ StringsKt__StringsJVMKt.isBlank(CharSequence) [arg 1, flow:37] (continuation shown above)
   └─ WebView.loadUrl(String) [arg 1, external method, flow:12]
Redelivery · WebViewActivity.onNewIntent(Intent)
└─ WebViewActivity.handleDeepLink(Intent) (same reader)
```

## Coverage

- Sibling branches show separate observed uses. App branches show possible tracked calls within the same read trace. Argument numbers identify tracked positions.
- Conditional outcomes and runtime reachability require verification.
- `com.example.deeplinkwebview.WebViewActivity` has 26,486 unresolved calls and 12 unresolved callbacks.
- [Local review](local-review/index.json) completed.
