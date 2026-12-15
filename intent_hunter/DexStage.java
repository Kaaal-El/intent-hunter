import com.google.gson.Gson;
import com.google.gson.GsonBuilder;
import com.google.gson.JsonArray;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.google.gson.TypeAdapter;
import com.google.gson.stream.JsonReader;
import com.google.gson.stream.JsonToken;
import com.google.gson.stream.JsonWriter;
import jadx.api.plugins.input.data.IClassData;
import jadx.api.plugins.input.data.ICodeReader;
import jadx.api.plugins.input.data.IFieldRef;
import jadx.api.plugins.input.data.IMethodData;
import jadx.api.plugins.input.data.IMethodProto;
import jadx.api.plugins.input.data.IMethodRef;
import jadx.api.plugins.input.insns.InsnData;
import jadx.api.plugins.input.insns.InsnIndexType;
import jadx.api.plugins.input.insns.Opcode;
import jadx.api.plugins.input.insns.custom.ISwitchPayload;
import jadx.core.Jadx;
import jadx.plugins.input.dex.DexReader;
import jadx.plugins.input.dex.sections.DexHeaderV41;
import jadx.plugins.input.dex.utils.DexCheckSum;

import java.io.IOException;
import java.lang.reflect.Modifier;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeSet;
import java.util.zip.ZipFile;

class DexStage {
    static final Gson JSON = new GsonBuilder().serializeNulls().disableHtmlEscaping()
            .setPrettyPrinting().create();
    private static final int CALLBACK_VISIBILITY = 0x1 | 0x4;
    private static final int STATIC = 0x8;
    private static final String PROGRESS_PATH = System.getenv("INTENT_HUNTER_JVM_PROGRESS");

    static final class Progress {
        private final String label;
        private final String total;
        private long count;
        private long lastUpdate;

        Progress(String label, int total) {
            this.label = label;
            this.total = total < 0 ? "-" : Integer.toString(total);
            report();
        }

        void step() {
            count++;
            if (PROGRESS_PATH != null && System.nanoTime() - lastUpdate >= 200_000_000) {
                report();
            }
        }

        void report() {
            report(label, count, total);
            lastUpdate = System.nanoTime();
        }

        static void report(String label, long count, String total) {
            if (PROGRESS_PATH == null) {
                return;
            }
            try {
                Files.writeString(Path.of(PROGRESS_PATH), label + "\t" + count + "\t" + total);
            } catch (IOException ignored) {
                // A failed progress update must not affect the analysis result.
            }
        }
    }

    record Invoke(String dex_file, int instruction_offset, int file_offset, String opcode,
                  String target_method, Integer call_site_index) {}
    record Method(String id, String signature, int access_flags, boolean has_code, List<Invoke> invokes) {}
    record Type(String descriptor, String superclass, List<String> interfaces, int access_flags,
                String dex_file, Integer classpath_index, int dex_header_offset, List<Method> methods) {}
    record DexIndex(int schema_version, String apk_sha256, List<Type> classes) {}
    record Callback(String signature, String status, String method_id, String dex_file,
                    Integer dex_header_offset, String external_class) {}
    record Root(String component, String type, String implementation, Boolean effective_enabled,
                List<String> warnings, List<Callback> callbacks) {}
    record ExcludedActivity(String component, String reason) {}
    record ActivityRoots(int schema_version, String apk_sha256, List<String> callbacks, List<Root> roots,
                         List<ExcludedActivity> excluded_activities) {}
    record Edge(String id, String caller, Invoke site, List<String> targets, List<String> unresolved) {}
    record GraphMethod(String id, String signature, String dex_file, int dex_header_offset,
                       int access_flags, boolean has_code, List<Edge> edges) {}
    record DispatchIndex(int schema_version, String apk_sha256, List<GraphMethod> methods) {}

    public static void main(String[] args) {
        try {
            switch (args[0]) {
                case "version" -> {
                    System.out.println(Jadx.getVersion());
                    System.out.println(Runtime.version());
                }
                case "index" -> write(args[3], index(args[1], read(args[2])));
                case "roots" -> write(args[3], roots(
                        read(args[1]), read(args[2]), Arrays.asList(args).subList(4, args.length)));
                case "dispatch" -> write(args[2], new Dispatch(read(args[1])).index());
                case "inputs" -> write(args[4], new InputDiscovery(Path.of(args[3]), read(args[2])).scan(args[1]));
                case "value-flow" -> write(args[5], new ValueFlow(read(args[2]), Path.of(args[3]), read(args[4]),
                        Arrays.asList(args).subList(6, args.length))
                        .scan(args[1]));
                default -> throw new IllegalArgumentException("Unknown DEX agent");
            }
        } catch (IOException | RuntimeException error) {
            System.err.println(error.getMessage());
            System.exit(1);
        }
    }

    private static JsonObject read(String path) throws IOException {
        try (var reader = Files.newBufferedReader(Path.of(path))) {
            return JsonParser.parseReader(reader).getAsJsonObject();
        }
    }

    private static void write(String path, Object artifact) throws IOException {
        try (var writer = Files.newBufferedWriter(Path.of(path))) {
            JSON.toJson(artifact, writer);
            writer.write("\n");
        }
    }

    static String string(JsonObject object, String key) {
        var value = object.get(key);
        return value == null || value.isJsonNull() ? null : value.getAsString();
    }

    private static DexIndex index(String apk, JsonObject inventory) throws IOException {
        var classes = new ArrayList<Type>();
        visitClasses(apk, inventory, false, (name, classpathIndex, offset, klass) -> {
            var methods = new ArrayList<Method>();
            klass.visitFieldsAndMethods(field -> {}, method -> methods.add(method(name, method)));
            classes.add(new Type(klass.getType(), klass.getSuperType(),
                    List.copyOf(klass.getInterfacesTypes()), klass.getAccessFlags(),
                    name, classpathIndex, offset, methods));
        });
        return new DexIndex(1, string(inventory, "apk_sha256"), classes);
    }

    interface ClassVisitor {
        void visit(String name, Integer classpathIndex, int offset, IClassData klass);
    }

    static void visitClasses(String apk, JsonObject inventory, boolean classpathOnly,
                             ClassVisitor visitor) throws IOException {
        int readerId = 0;
        var members = inventory.getAsJsonArray("dex_files");
        var classes = new Progress("Reading DEX classes", -1);
        var progress = new Progress("Reading DEX members", members.size());
        try (var zip = new ZipFile(apk)) {
            for (var item : members) {
                var dex = item.getAsJsonObject();
                String name = string(dex, "name");
                var slot = dex.get("classpath_index");
                Integer classpathIndex = slot.isJsonNull() ? null : slot.getAsInt();
                if (classpathOnly && classpathIndex == null) {
                    progress.step();
                    continue;
                }
                byte[] bytes;
                try (var stream = zip.getInputStream(zip.getEntry(name))) {
                    bytes = stream.readAllBytes();
                }
                try {
                    var container = DexHeaderV41.readIfPresent(bytes);
                    var offsets = container == null ? List.of(0) : DexHeaderV41.readSubDexOffsets(bytes, container);
                    for (int offset : offsets) {
                        DexCheckSum.verify(name, bytes, offset);
                        var reader = new DexReader(++readerId, name, bytes, offset);
                        reader.visitClasses(klass -> {
                            visitor.visit(name, classpathIndex, offset, klass);
                            classes.step();
                        });
                    }
                } catch (RuntimeException error) {
                    String operation = classpathOnly ? "read" : "index";
                    throw new IllegalArgumentException("Cannot " + operation + " " + name + ": " + error, error);
                }
                progress.step();
            }
        }
        progress.report();
    }

    private static String descriptor(IMethodProto proto) {
        return "(" + String.join("", proto.getArgTypes()) + ")" + proto.getReturnType();
    }

    static String signature(IMethodRef ref) {
        ref.load();
        return ref.getName() + descriptor(ref);
    }

    private static Method method(String dex, IMethodData method) {
        var ref = method.getMethodRef();
        var signature = signature(ref);
        var invokes = new ArrayList<Invoke>();
        var code = method.getCodeReader();
        if (code != null) {
            code.visitInstructions(insn -> {
                if (!insn.getOpcode().name().startsWith("INVOKE_")) {
                    return;
                }
                insn.decode();
                String target = null;
                Integer callSite = null;
                if (insn.getIndexType() == InsnIndexType.CALL_SITE) {
                    callSite = insn.getIndex();
                } else {
                    var callee = insn.getIndexAsMethod();
                    var calleeSignature = signature(callee);
                    target = callee.getParentClassType() + "->" + calleeSignature;
                }
                invokes.add(new Invoke(dex, insn.getOffset(), insn.getFileOffset(),
                        insn.getOpcodeMnemonic(), target, callSite));
            });
        }
        return new Method(ref.getParentClassType() + "->" + signature, signature,
                method.getAccessFlags(), code != null, invokes);
    }

    private static ActivityRoots roots(JsonObject index, JsonObject inventory, List<String> signatures) {
        String hash = string(index, "apk_sha256");
        if (hash == null || !hash.equals(string(inventory, "apk_sha256"))) {
            throw new IllegalArgumentException("DEX index and component inventory must have the same APK SHA-256");
        }
        if (index.get("schema_version").getAsInt() != 1 || inventory.get("schema_version").getAsInt() != 1) {
            throw new IllegalArgumentException("Unsupported input schema version");
        }
        var classes = new HashMap<String, JsonObject>();
        for (var entry : index.getAsJsonArray("classes")) {
            var klass = entry.getAsJsonObject();
            if (!klass.get("classpath_index").isJsonNull()) {
                // Intake orders canonical members by classpath position.
                classes.putIfAbsent(string(klass, "descriptor"), klass);
            }
        }
        var roots = new ArrayList<Root>();
        var excluded = new ArrayList<ExcludedActivity>();
        var components = inventory.getAsJsonArray("components");
        var progress = new Progress("Resolving activity roots", components.size());
        for (var entry : components) {
            var component = entry.getAsJsonObject();
            var type = string(component, "type");
            boolean alias = "activity-alias".equals(type);
            if (!alias && !"activity".equals(type)) {
                progress.step();
                continue;
            }
            String name = string(component, "name");
            String implementation = alias ? string(component, "alias_target") : name;
            String descriptor = implementation == null ? null : "L" + implementation.replace('.', '/') + ";";
            String exclusion = string(component, "activity_exclusion");
            if (exclusion == null) {
                var klass = classes.get(descriptor);
                if (klass == null) {
                    exclusion = "activity implementation is missing from the DEX index";
                } else {
                    int access = klass.get("access_flags").getAsInt();
                    if (Modifier.isAbstract(access) || Modifier.isInterface(access)) {
                        exclusion = "activity implementation is abstract or an interface";
                    }
                }
            }
            if (exclusion != null) {
                excluded.add(new ExcludedActivity(name, exclusion));
                progress.step();
                continue;
            }
            var flags = new ArrayList<String>();
            for (var warning : component.getAsJsonArray("warnings")) {
                flags.add(warning.getAsString());
            }
            var callbacks = new ArrayList<Callback>();
            for (String signature : signatures) {
                callbacks.add(resolve(classes, descriptor, signature));
            }
            roots.add(new Root(name, type, implementation, true, flags, callbacks));
            progress.step();
        }
        progress.report();
        return new ActivityRoots(1, hash, signatures, roots, excluded);
    }

    private static Callback resolve(Map<String, JsonObject> classes, String type, String signature) {
        var visited = new HashSet<String>();
        while (type != null) {
            if (!visited.add(type)) {
                return unresolved(signature, "inheritance_cycle", type);
            }
            var klass = classes.get(type);
            if (klass == null) {
                return unresolved(signature, visited.size() == 1 ? "missing_activity" : "external_superclass", type);
            }
            for (var entry : klass.getAsJsonArray("methods")) {
                var method = entry.getAsJsonObject();
                int flags = method.get("access_flags").getAsInt();
                if (signature.equals(string(method, "signature")) && (flags & CALLBACK_VISIBILITY) != 0
                        && (flags & STATIC) == 0) {
                    return new Callback(signature, method.get("has_code").getAsBoolean() ? "resolved" : "no_code",
                            string(method, "id"), string(klass, "dex_file"),
                            klass.get("dex_header_offset").getAsInt(), null);
                }
            }
            if (signature.equals("<init>()V")) {
                break;
            }
            type = string(klass, "superclass");
        }
        return unresolved(signature, "no_callback", null);
    }

    private static Callback unresolved(String signature, String status, String externalClass) {
        return new Callback(signature, status, null, null, null, externalClass);
    }

    private static class Dispatch {
        private static final int PRIVATE = 0x2;
        private static final int NATIVE = 0x100;
        private static final int INTERFACE = 0x200;
        private static final int ABSTRACT = 0x400;
        private static final String OBJECT = "Ljava/lang/Object;";
        private static final Set<String> OBJECT_METHODS = Set.of(
                "clone()Ljava/lang/Object;", "equals(Ljava/lang/Object;)Z", "finalize()V",
                "getClass()Ljava/lang/Class;", "hashCode()I", "notify()V", "notifyAll()V",
                "toString()Ljava/lang/String;", "wait()V", "wait(J)V", "wait(JI)V");
        private final String hash;
        private final Map<String, Type> types = new LinkedHashMap<>();
        private final Map<String, Method> methods = new HashMap<>();
        private final Map<String, List<String>> children = new HashMap<>();
        private final Map<String, List<Type>> receivers = new HashMap<>();
        private final Map<String, Resolution> virtualCalls = new HashMap<>();

        record Resolution(List<String> targets, List<String> unresolved) {}

        Dispatch(JsonObject input) {
            DexIndex index = JSON.fromJson(input, DexIndex.class);
            if (index.schema_version() != 1 || index.apk_sha256() == null) {
                throw new IllegalArgumentException("Expected a version 1 DEX index with an APK SHA-256");
            }
            hash = index.apk_sha256();
            for (Type type : index.classes()) {
                if (type.classpath_index() == null || types.putIfAbsent(type.descriptor(), type) != null) {
                    continue;
                }
                for (Method method : type.methods()) {
                    methods.put(method.id(), method);
                }
                for (String parent : type.interfaces()) {
                    children.computeIfAbsent(parent, key -> new ArrayList<>()).add(type.descriptor());
                }
                if (type.superclass() != null) {
                    children.computeIfAbsent(type.superclass(), key -> new ArrayList<>()).add(type.descriptor());
                }
            }
        }

        DispatchIndex index() {
            var result = new ArrayList<GraphMethod>();
            var progress = new Progress("Resolving dispatch methods", methods.size());
            for (Type type : types.values()) {
                for (Method method : type.methods()) {
                    var edges = new ArrayList<Edge>();
                    for (Invoke site : method.invokes()) {
                        Resolution resolution = resolve(type, site);
                        edges.add(new Edge(method.id() + "@" + site.instruction_offset(), method.id(), site,
                                resolution.targets(), resolution.unresolved()));
                    }
                    result.add(new GraphMethod(method.id(), method.signature(), type.dex_file(),
                            type.dex_header_offset(), method.access_flags(), method.has_code(), edges));
                    progress.step();
                }
            }
            progress.report();
            return new DispatchIndex(1, hash, result);
        }

        private Resolution resolve(Type caller, Invoke site) {
            String opcode = site.opcode().split("/", 2)[0];
            String reference = site.target_method();
            if (opcode.equals("invoke-custom") || opcode.equals("invoke-polymorphic")) {
                return new Resolution(List.of(), List.of("dynamic_invocation"));
            }
            if (reference == null) {
                return new Resolution(List.of(), List.of("missing_method_reference"));
            }
            int separator = reference.indexOf("->");
            String owner = reference.substring(0, separator);
            String signature = reference.substring(separator + 2);
            if (opcode.equals("invoke-virtual") || opcode.equals("invoke-interface")) {
                return virtualCalls.computeIfAbsent(reference, key -> virtual(owner, signature));
            }
            var targets = new TreeSet<String>();
            var unresolved = new TreeSet<String>();
            recordBoundary(owner, signature, unresolved);
            switch (opcode) {
                case "invoke-direct" -> {
                    addTarget(methods.get(reference), targets, unresolved);
                    if (!types.containsKey(owner)) {
                        unresolved.add("external_method");
                    }
                }
                case "invoke-static" -> {
                    Type type = types.get(owner);
                    if (type == null) {
                        unresolved.add("external_method");
                    }
                    if (type != null && (type.access_flags() & INTERFACE) != 0) {
                        addTarget(methods.get(reference), targets, unresolved);
                    } else {
                        addTarget(inClassChain(owner, signature, STATIC, 0, unresolved), targets, unresolved);
                    }
                }
                case "invoke-super" -> {
                    Type type = types.get(owner);
                    if ((type != null && (type.access_flags() & INTERFACE) != 0)
                            || caller.interfaces().contains(owner)) {
                        addDefaults(List.of(owner), signature, targets, unresolved);
                    } else {
                        addTarget(inClassChain(caller.superclass(), signature, 0, STATIC | PRIVATE, unresolved),
                                targets, unresolved);
                    }
                }
                default -> unresolved.add("unsupported_invoke");
            }
            return result(targets, unresolved);
        }

        private Resolution virtual(String owner, String signature) {
            var targets = new TreeSet<String>();
            var unresolved = new TreeSet<String>();
            recordBoundary(owner, signature, unresolved);
            if (!types.containsKey(owner)) {
                unresolved.add("external_method");
            }
            for (Type receiver : receivers.computeIfAbsent(owner, this::concreteDescendants)) {
                var gaps = new TreeSet<String>();
                Method method = inClassChain(receiver.descriptor(), signature, 0, STATIC | PRIVATE, gaps);
                if (method != null) {
                    addTarget(method, targets, unresolved);
                } else {
                    var interfaces = new LinkedHashSet<String>();
                    var visited = new HashSet<String>();
                    for (Type type = receiver; type != null && visited.add(type.descriptor());
                            type = types.get(type.superclass())) {
                        interfaces.addAll(type.interfaces());
                    }
                    var defaults = new TreeSet<String>();
                    if (!OBJECT_METHODS.contains(signature)) {
                        addDefaults(interfaces, signature, defaults, gaps);
                    }
                    if (defaults.isEmpty() && gaps.isEmpty()) {
                        gaps.add("no_dispatch_target");
                    }
                    targets.addAll(defaults);
                    unresolved.addAll(gaps);
                }
            }
            return result(targets, unresolved);
        }

        private List<Type> concreteDescendants(String owner) {
            var result = new ArrayList<Type>();
            var pending = new ArrayDeque<String>();
            var visited = new HashSet<String>();
            pending.add(owner);
            while (!pending.isEmpty()) {
                String name = pending.remove();
                if (!visited.add(name)) {
                    continue;
                }
                Type type = types.get(name);
                if (type != null && (type.access_flags() & (INTERFACE | ABSTRACT)) == 0) {
                    result.add(type);
                }
                pending.addAll(children.getOrDefault(name, List.of()));
            }
            return result;
        }

        private Method inClassChain(String name, String signature, int required, int excluded,
                                    TreeSet<String> unresolved) {
            var visited = new HashSet<String>();
            while (name != null) {
                if (!visited.add(name)) {
                    unresolved.add("inheritance_cycle");
                    break;
                }
                Type type = types.get(name);
                if (type == null) {
                    if (!name.equals(OBJECT) || OBJECT_METHODS.contains(signature)) {
                        unresolved.add("external_method");
                    }
                    break;
                }
                Method method = methods.get(name + "->" + signature);
                if (method != null && (method.access_flags() & required) == required
                        && (method.access_flags() & excluded) == 0) {
                    return method;
                }
                name = type.superclass();
            }
            return null;
        }

        private void addDefaults(Iterable<String> interfaces, String signature, TreeSet<String> targets,
                                 TreeSet<String> unresolved) {
            var declarations = new LinkedHashMap<String, Method>();
            for (String name : interfaceAncestors(interfaces, unresolved)) {
                Method method = methods.get(name + "->" + signature);
                if (method != null && (method.access_flags() & (STATIC | PRIVATE)) == 0) {
                    declarations.put(name, method);
                }
            }
            var overridden = new HashSet<String>();
            for (String name : declarations.keySet()) {
                overridden.addAll(interfaceAncestors(types.get(name).interfaces(), unresolved));
            }
            declarations.keySet().removeAll(overridden);
            var concrete = declarations.values().stream()
                    .filter(method -> (method.access_flags() & ABSTRACT) == 0).toList();
            if (concrete.size() > 1) {
                unresolved.add("ambiguous_interface_default");
            }
            for (Method method : concrete) {
                addTarget(method, targets, unresolved);
            }
        }

        private LinkedHashSet<String> interfaceAncestors(Iterable<String> interfaces, TreeSet<String> unresolved) {
            var pending = new ArrayDeque<String>();
            var visited = new LinkedHashSet<String>();
            interfaces.forEach(pending::add);
            while (!pending.isEmpty()) {
                String name = pending.remove();
                if (!visited.add(name)) {
                    continue;
                }
                Type type = types.get(name);
                if (type == null) {
                    unresolved.add("external_method");
                } else {
                    pending.addAll(type.interfaces());
                }
            }
            return visited;
        }

        private static void addTarget(Method method, TreeSet<String> targets, TreeSet<String> unresolved) {
            if (method == null) {
                return;
            }
            if ((method.access_flags() & ABSTRACT) != 0) {
                unresolved.add("abstract_target");
                return;
            }
            targets.add(method.id());
            if ((method.access_flags() & NATIVE) != 0) {
                unresolved.add("native_method");
            } else if (!method.has_code()) {
                unresolved.add("method_without_code");
            }
        }

        private static void recordBoundary(String owner, String signature, TreeSet<String> unresolved) {
            if ((owner.equals("Ljava/lang/reflect/Method;") && signature.startsWith("invoke("))
                    || (owner.equals("Ljava/lang/reflect/Constructor;") && signature.startsWith("newInstance("))
                    || (owner.equals("Ljava/lang/Class;") && signature.startsWith("newInstance("))) {
                unresolved.add("reflection");
            }
            boolean dexLoader = owner.equals("Ldalvik/system/DexClassLoader;")
                    || owner.equals("Ldalvik/system/InMemoryDexClassLoader;")
                    || owner.equals("Ldalvik/system/PathClassLoader;")
                    || owner.equals("Ldalvik/system/BaseDexClassLoader;")
                    || owner.equals("Ldalvik/system/DexFile;");
            if ((owner.equals("Ljava/lang/Class;") && signature.startsWith("forName("))
                    || ((owner.equals("Ljava/lang/ClassLoader;") || dexLoader)
                    && (signature.startsWith("loadClass(") || signature.startsWith("findClass(")
                    || signature.startsWith("defineClass(")))
                    || (dexLoader && (signature.startsWith("<init>(") || signature.startsWith("loadDex(")))
                    || (owner.equals("Ljava/lang/invoke/MethodHandles$Lookup;")
                    && signature.startsWith("defineClass("))) {
                unresolved.add("dynamic_loading");
            }
            if ((owner.equals("Ljava/lang/System;") || owner.equals("Ljava/lang/Runtime;"))
                    && (signature.startsWith("load(") || signature.startsWith("loadLibrary("))) {
                unresolved.add("native_loading");
            }
        }

        private static Resolution result(TreeSet<String> targets, TreeSet<String> unresolved) {
            if (targets.isEmpty() && unresolved.isEmpty()) {
                unresolved.add("no_dispatch_target");
            }
            return new Resolution(List.copyOf(targets), List.copyOf(unresolved));
        }
    }
}

class InputDiscovery {
    private static final String INTENT = "Landroid/content/Intent;";
    private static final String BUNDLE = "Landroid/os/Bundle;";
    private static final String BASE_BUNDLE = "Landroid/os/BaseBundle;";
    private static final String ACTIVITY = "Landroid/app/Activity;";
    private static final String STRING_ARG = "(Ljava/lang/String;";
    private static final String NEW_INTENT = "onNewIntent(" + INTENT + ")V";
    private static final String CALLER = "Landroid/app/ComponentCaller;";
    private static final String GET_INTENT = "getIntent()" + INTENT;
    private static final String GET_EXTRAS = "getExtras()" + BUNDLE;
    private static final String UNKNOWN = "unknown";
    private static final int RESULT = -1;
    private static final Origin UNKNOWN_ORIGIN = new Origin(UNKNOWN, null);
    private static final Set<String> SAVED_STATE_CALLBACKS = Set.of(
            "onCreate", "onPostCreate", "onRestoreInstanceState");
    static final Set<String> FRAMEWORK_ACTIVITIES = Set.of(ACTIVITY,
            "Landroid/accounts/AccountAuthenticatorActivity;", "Landroid/app/ActivityGroup;",
            "Landroid/app/AliasActivity;", "Landroid/app/ExpandableListActivity;",
            "Landroid/app/LauncherActivity;", "Landroid/app/ListActivity;",
            "Landroid/app/NativeActivity;", "Landroid/app/TabActivity;",
            "Landroid/preference/PreferenceActivity;");
    private static final Set<String> INTENT_GETTERS = Set.of(
            "getBooleanExtra", "getByteExtra", "getShortExtra", "getCharExtra", "getIntExtra",
            "getLongExtra", "getFloatExtra", "getDoubleExtra", "getStringExtra",
            "getCharSequenceExtra", "getParcelableExtra", "getParcelableArrayExtra",
            "getParcelableArrayListExtra", "getSerializableExtra", "getIntegerArrayListExtra",
            "getStringArrayListExtra", "getCharSequenceArrayListExtra", "getBooleanArrayExtra",
            "getByteArrayExtra", "getShortArrayExtra", "getCharArrayExtra", "getIntArrayExtra",
            "getLongArrayExtra", "getFloatArrayExtra", "getDoubleArrayExtra", "getStringArrayExtra",
            "getCharSequenceArrayExtra", "getBundleExtra", "hasExtra");
    private static final Set<String> BUNDLE_GETTERS = Set.of(
            "get", "containsKey", "getBoolean", "getByte", "getShort", "getChar", "getInt",
            "getLong", "getFloat", "getDouble", "getString", "getCharSequence", "getParcelable",
            "getParcelableArray", "getParcelableArrayList", "getSparseParcelableArray",
            "getSerializable", "getIntegerArrayList", "getStringArrayList", "getCharSequenceArrayList",
            "getBooleanArray", "getByteArray", "getShortArray", "getCharArray", "getIntArray",
            "getLongArray", "getFloatArray", "getDoubleArray", "getStringArray",
            "getCharSequenceArray", "getBundle", "getBinder", "getSize", "getSizeF");

    record Origin(String kind, String intent_origin) {}
    record Value(String literal, Origin origin) {}
    record Call(String owner, String signature, String kind, boolean keyed, boolean frameworkTarget) {}
    record Instruction(DexCode.Op op, String literal, Call call) {}
    record Location(String dex, int header) {}
    record IndexedMethod(String signature, Location location) {}
    record Site(String edgeId, String dex, int fileOffset, String opcode, String target,
                boolean frameworkTarget) {}
    record Read(String id, String method_id, String edge_id, String dex_file, int dex_header_offset,
                int instruction_offset, int file_offset, String getter, String kind, String key_status,
                String key, Origin receiver_origin, List<String> roots) {}
    record Artifact(int schema_version, String apk_sha256, List<Read> reads) {}

    private final JsonObject inventory;
    private final String hash;
    private final Map<String, IndexedMethod> methods = new LinkedHashMap<>();
    private final Map<String, Map<Integer, Site>> sites = new HashMap<>();
    private final Map<String, List<String>> roots = new HashMap<>();
    private final Set<String> callbacks = new HashSet<>();
    private final Map<String, String> parents = new HashMap<>();
    private final Map<String, ICodeReader> code = new HashMap<>();

    InputDiscovery(Path graph, JsonObject inventory) throws IOException {
        this.inventory = inventory;
        hash = DexStage.string(inventory, "apk_sha256");
        String graphHash = null;
        String traversal = null;
        int version = 0;
        var sections = new HashSet<String>();
        try (var reader = new JsonReader(Files.newBufferedReader(graph))) {
            reader.beginObject();
            while (reader.hasNext()) {
                String section = reader.nextName();
                sections.add(section);
                switch (section) {
                    case "apk_sha256" -> graphHash = DexStage.JSON.fromJson(reader, String.class);
                    case "schema_version" -> version = reader.nextInt();
                    case "traversal_status" -> traversal = DexStage.JSON.fromJson(reader, String.class);
                    case "methods" -> readMethods(reader);
                    case "edges" -> readSites(reader);
                    case "roots" -> readRoots(reader);
                    default -> reader.skipValue();
                }
            }
            reader.endObject();
            if (reader.peek() != JsonToken.END_DOCUMENT) {
                throw new IllegalArgumentException("Unexpected data after call graph");
            }
        }
        if (hash == null || !hash.equals(graphHash) || version != 1
                || inventory.get("schema_version").getAsInt() != 1) {
            throw new IllegalArgumentException("Expected version 1 artifacts with matching APK SHA-256 values");
        }
        if (!"complete".equals(traversal)) {
            throw new IllegalArgumentException("Input discovery requires a completed call graph");
        }
        if (!sections.containsAll(Set.of("methods", "edges", "roots"))) {
            throw new IllegalArgumentException("Call graph must contain methods, edges, and roots");
        }
        for (var entry : sites.entrySet()) {
            if (!methods.containsKey(entry.getKey())) {
                throw new IllegalArgumentException("Invalid call graph edge "
                        + entry.getValue().values().iterator().next().edgeId());
            }
        }
    }

    private void readMethods(JsonReader reader) throws IOException {
        reader.beginArray();
        while (reader.hasNext()) {
            var method = JsonParser.parseReader(reader).getAsJsonObject();
            String id = DexStage.string(method, "id");
            var location = new Location(DexStage.string(method, "dex_file"), method.get("dex_header_offset").getAsInt());
            if (methods.put(id, new IndexedMethod(DexStage.string(method, "signature"), location)) != null) {
                throw new IllegalArgumentException("Duplicate call graph method " + id);
            }
        }
        reader.endArray();
    }

    private void readSites(JsonReader reader) throws IOException {
        var progress = new DexStage.Progress("Indexing call sites", -1);
        reader.beginArray();
        while (reader.hasNext()) {
            String caller = null;
            String id = null;
            JsonObject invoke = null;
            Boolean frameworkTarget = null;
            reader.beginObject();
            while (reader.hasNext()) {
                switch (reader.nextName()) {
                    case "caller" -> caller = reader.nextString();
                    case "id" -> id = reader.nextString();
                    case "site" -> invoke = JsonParser.parseReader(reader).getAsJsonObject();
                    case "targets" -> {
                        reader.beginArray();
                        frameworkTarget = !reader.hasNext();
                        while (reader.hasNext()) {
                            reader.skipValue();
                        }
                        reader.endArray();
                    }
                    default -> reader.skipValue();
                }
            }
            reader.endObject();
            if (caller == null || id == null || invoke == null || frameworkTarget == null) {
                throw new IllegalArgumentException("Invalid call graph edge " + id);
            }
            int offset = invoke.get("instruction_offset").getAsInt();
            var site = new Site(id, DexStage.string(invoke, "dex_file"), invoke.get("file_offset").getAsInt(),
                    DexStage.string(invoke, "opcode"), DexStage.string(invoke, "target_method"), frameworkTarget);
            if (sites.computeIfAbsent(caller, ignored -> new HashMap<>()).put(offset, site) != null) {
                throw new IllegalArgumentException("Invalid call graph edge " + id);
            }
            progress.step();
        }
        reader.endArray();
        progress.report();
    }

    private void readRoots(JsonReader reader) throws IOException {
        reader.beginArray();
        while (reader.hasNext()) {
            String name = null;
            var reachable = new ArrayList<String>();
            reader.beginObject();
            while (reader.hasNext()) {
                switch (reader.nextName()) {
                    case "component" -> name = reader.nextString();
                    case "reachable_method_ids" -> {
                        reader.beginArray();
                        while (reader.hasNext()) {
                            reachable.add(reader.nextString());
                        }
                        reader.endArray();
                    }
                    case "entry_method_ids" -> {
                        reader.beginArray();
                        while (reader.hasNext()) {
                            callbacks.add(reader.nextString());
                        }
                        reader.endArray();
                    }
                    default -> reader.skipValue();
                }
            }
            reader.endObject();
            for (String method : reachable) {
                roots.computeIfAbsent(method, ignored -> new ArrayList<>()).add(name);
            }
        }
        reader.endArray();
    }

    Artifact scan(String apk) throws IOException {
        var locations = new HashMap<String, Location>();
        DexStage.visitClasses(apk, inventory, true, (file, slot, header, klass) -> {
            String type = klass.getType();
            parents.putIfAbsent(type, klass.getSuperType());
            Location location = new Location(file, header);
            klass.visitFieldsAndMethods(field -> {}, method -> {
                var ref = method.getMethodRef();
                String id = type + "->" + DexStage.signature(ref);
                var indexed = methods.get(id);
                if (indexed == null || !location.equals(indexed.location())) {
                    return;
                }
                if (locations.put(id, location) != null) {
                    throw new IllegalArgumentException("Duplicate method in DEX " + id);
                }
                if (sites.containsKey(id) && method.getCodeReader() != null) {
                    code.put(id, method.getCodeReader().copy());
                }
            });
        });
        var reads = new ArrayList<Read>();
        var progress = new DexStage.Progress("Scanning methods for input reads", methods.size());
        for (String id : methods.keySet()) {
            Location location = locations.get(id);
            if (location == null || !roots.containsKey(id)) {
                throw new IllegalArgumentException("Unknown or unreachable call graph method " + id);
            }
            if (sites.containsKey(id)) {
                if (!code.containsKey(id)) {
                    throw new IllegalArgumentException("Missing DEX code for " + id);
                }
                reads.addAll(reads(id, location, code.get(id), sites.get(id)));
            }
            progress.step();
        }
        progress.report();
        return new Artifact(1, hash, reads);
    }

    private List<Read> reads(String method, Location location, ICodeReader reader,
                             Map<Integer, Site> edges) {
        var instructions = new ArrayList<Instruction>();
        var remaining = new HashSet<>(edges.keySet());
        reader.visitInstructions(insn -> {
            insn.decode();
            var op = DexCode.Op.read(insn);
            String name = op.opcode().name();
            int offset = op.offset();
            Call call = null;
            if (name.startsWith("INVOKE_")) {
                var site = edges.get(offset);
                if (site == null) {
                    throw new IllegalArgumentException("Missing call graph edge at " + method + "@" + offset);
                }
                remaining.remove(offset);
                if (insn.getFileOffset() != site.fileOffset()
                        || !location.dex().equals(site.dex())
                        || !insn.getOpcodeMnemonic().equals(site.opcode())) {
                    throw new IllegalArgumentException("Mismatched call site at " + method + "@" + offset);
                }
                if (insn.getIndexType() == InsnIndexType.METHOD_REF) {
                    var ref = insn.getIndexAsMethod();
                    String signature = DexStage.signature(ref);
                    String owner = ref.getParentClassType();
                    if (!(owner + "->" + signature).equals(site.target())) {
                        throw new IllegalArgumentException("Mismatched call target at " + method + "@" + offset);
                    }
                    if (!name.startsWith("INVOKE_STATIC") && op.regs().length > 0
                            && !name.startsWith("INVOKE_POLYMORPHIC")) {
                        call = classify(owner, signature, site.frameworkTarget());
                    }
                }
            }
            instructions.add(new Instruction(op, op.stringLiteral(), call));
        });
        if (!remaining.isEmpty()) {
            throw new IllegalArgumentException("Call graph edges absent from DEX for " + method);
        }
        if (instructions.stream().noneMatch(insn -> insn.call() != null && insn.call().kind() != null)) {
            return List.of();
        }

        var initial = new HashMap<Integer, Value>();
        if (callbacks.contains(method)) {
            String signature = methods.get(method).signature();
            int lastRegister = reader.getRegistersCount() - 1;
            if (NEW_INTENT.equals(signature)) {
                initial.put(lastRegister, value(new Origin("on_new_intent", null)));
            } else if (signature.equals("onNewIntent(" + INTENT + CALLER + ")V")) {
                initial.put(lastRegister - 1, value(new Origin("on_new_intent", null)));
            } else if (signature.equals("onActivityResult(II" + INTENT + ")V")
                    || signature.equals("onActivityReenter(I" + INTENT + ")V")) {
                initial.put(lastRegister, value(new Origin("activity_result_intent", null)));
            } else if (signature.equals("onActivityResult(II" + INTENT + CALLER + ")V")) {
                initial.put(lastRegister - 1, value(new Origin("activity_result_intent", null)));
            } else {
                for (String name : SAVED_STATE_CALLBACKS) {
                    if (signature.equals(name + "(" + BUNDLE + ")V")) {
                        initial.put(lastRegister, value(new Origin("saved_state", null)));
                    } else if (signature.equals(name + "(" + BUNDLE + "Landroid/os/PersistableBundle;)V")) {
                        initial.put(lastRegister - 1, value(new Origin("saved_state", null)));
                    }
                }
            }
        }

        var states = track(instructions, reader, initial);
        var result = new ArrayList<Read>();
        for (var insn : instructions) {
            var call = insn.call();
            var state = states.get(insn.op().offset());
            if (call == null || call.kind() == null || state == null) {
                continue;
            }
            String key = null;
            if (call.keyed() && insn.op().regs().length > 1) {
                var keyValue = state.get(insn.op().regs()[1]);
                key = keyValue == null ? null : keyValue.literal();
            }
            var site = edges.get(insn.op().offset());
            String edgeId = site.edgeId();
            result.add(new Read("read:" + edgeId, method, edgeId, location.dex(), location.header(),
                    insn.op().offset(), site.fileOffset(), site.target(),
                    call.kind(), call.keyed() ? (key == null ? UNKNOWN : "known") : "not_applicable",
                    key, origin(state.get(insn.op().regs()[0])), roots.getOrDefault(method, List.of())));
        }
        return result;
    }

    private Call classify(String owner, String signature, boolean frameworkTarget) {
        int args = signature.indexOf('(');
        String name = signature.substring(0, args);
        boolean keyed = signature.startsWith(STRING_ARG, args);
        String kind = null;
        if (INTENT.equals(owner) || (frameworkTarget && inherits(owner, Set.of(INTENT)))) {
            owner = INTENT;
            if (GET_EXTRAS.equals(signature)) {
                kind = "intent_extras_bundle";
            } else if (Set.of("getData()Landroid/net/Uri;", "getDataString()Ljava/lang/String;",
                    "getScheme()Ljava/lang/String;").contains(signature)) {
                kind = "intent_data";
            } else if (keyed && INTENT_GETTERS.contains(name)) {
                kind = "intent_extra";
            }
        } else if ((BUNDLE.equals(owner) || BASE_BUNDLE.equals(owner)) && keyed
                && BUNDLE_GETTERS.contains(name)) {
            kind = "bundle_value";
        }
        if (kind == null && !GET_INTENT.equals(signature)) {
            return null;
        }
        return new Call(owner, signature, kind, keyed, frameworkTarget);
    }

    private boolean isActivity(String owner) {
        return inherits(owner, FRAMEWORK_ACTIVITIES);
    }

    private boolean inherits(String owner, Set<String> ancestors) {
        var seen = new HashSet<String>();
        for (String type = owner; type != null && seen.add(type); type = parents.get(type)) {
            if (ancestors.contains(type)) {
                return true;
            }
        }
        return false;
    }

    private static Value value(Origin origin) {
        return new Value(null, origin);
    }

    private static Origin origin(Value value) {
        return value == null || value.origin() == null ? UNKNOWN_ORIGIN : value.origin();
    }

    private Value result(Call call, int receiver, Map<Integer, Value> state) {
        if (GET_INTENT.equals(call.signature()) && call.frameworkTarget() && isActivity(call.owner())) {
            return value(new Origin("activity_get_intent", null));
        }
        if (INTENT.equals(call.owner()) && call.signature().endsWith(")" + BUNDLE)
                && call.kind() != null) {
            String via = GET_EXTRAS.equals(call.signature()) ? "intent_extras_bundle" : "intent_bundle_extra";
            return value(new Origin(via, origin(state.get(receiver)).kind()));
        }
        if ("bundle_value".equals(call.kind()) && call.signature().endsWith(")" + BUNDLE)) {
            return state.get(receiver);
        }
        return null;
    }

    private Map<Integer, Map<Integer, Value>> track(List<Instruction> instructions, ICodeReader reader,
                                                    Map<Integer, Value> initial) {
        var control = new DexCode(instructions.stream().map(Instruction::op).toList(), reader);
        var states = new HashMap<Integer, Map<Integer, Value>>();
        var pending = new ArrayDeque<Integer>();
        merge(0, initial, states, pending);
        while (!pending.isEmpty()) {
            int offset = pending.removeFirst();
            var insn = instructions.get(control.index(offset));
            var before = states.get(offset);
            var after = transfer(insn, before);
            for (int next : control.normal(offset)) {
                merge(next, after, states, pending);
            }
            if (!control.exceptional(offset).isEmpty()) {
                var handlerState = new HashMap<>(before);
                handlerState.remove(RESULT);
                for (int next : control.exceptional(offset)) {
                    merge(next, handlerState, states, pending);
                }
            }
        }
        return states;
    }

    private static void merge(int offset, Map<Integer, Value> incoming,
                              Map<Integer, Map<Integer, Value>> states, ArrayDeque<Integer> pending) {
        var current = states.get(offset);
        if (current == null) {
            states.put(offset, new HashMap<>(incoming));
            pending.add(offset);
        } else {
            var joined = new HashMap<>(current);
            if (joined.entrySet().removeIf(entry -> !entry.getValue().equals(incoming.get(entry.getKey())))) {
                states.put(offset, joined);
                pending.add(offset);
            }
        }
    }

    private Map<Integer, Value> transfer(Instruction insn, Map<Integer, Value> before) {
        var after = new HashMap<>(before);
        after.remove(RESULT);
        var regs = insn.op().regs();
        switch (insn.op().opcode()) {
            case CONST_STRING -> after.put(regs[0], new Value(insn.literal(), null));
            case MOVE, MOVE_OBJECT -> assign(after, regs[0], before.get(regs[1]));
            case MOVE_RESULT -> assign(after, regs[0], before.get(RESULT));
            case UNKNOWN -> after.clear();
            default -> {
                if (insn.call() != null) {
                    assign(after, RESULT, result(insn.call(), regs[0], before));
                } else if (regs.length > 0 && DexCode.writesRegister(insn.op().raw())) {
                    after.remove(regs[0]);
                }
            }
        }
        return after;
    }

    private static void assign(Map<Integer, Value> state, int register, Value value) {
        if (value == null) {
            state.remove(register);
        } else {
            state.put(register, value);
        }
    }

}

class DexCode {
    record Op(Opcode opcode, String mnemonic, int offset, int fileOffset, int raw,
              int[] regs, int target, int[] cases, String stringLiteral) {
        static Op read(InsnData insn) {
            int[] regs = new int[Math.max(0, insn.getRegsCount())];
            for (int index = 0; index < regs.length; index++) {
                regs[index] = insn.getReg(index);
            }
            int[] cases = insn.getPayload() instanceof ISwitchPayload payload
                    ? payload.getTargets() : null;
            return new Op(insn.getOpcode(), insn.getOpcodeMnemonic(), insn.getOffset(),
                    insn.getFileOffset(), insn.getRawOpcodeUnit() & 0xff, regs, insn.getTarget(), cases,
                    insn.getOpcode() == Opcode.CONST_STRING ? insn.getIndexAsString() : null);
        }

        boolean invoke() {
            return opcode.name().startsWith("INVOKE_");
        }

        boolean conditional() {
            return opcode.name().startsWith("IF_");
        }

        boolean switchBranch() {
            return opcode == Opcode.PACKED_SWITCH || opcode == Opcode.SPARSE_SWITCH;
        }
    }

    private final Map<Integer, Integer> indexes = new HashMap<>();
    private final Map<Integer, List<Integer>> normal = new HashMap<>();
    private final Map<Integer, List<Integer>> exceptional = new HashMap<>();

    DexCode(List<Op> ops, ICodeReader reader) {
        for (int i = 0; i < ops.size(); i++) {
            indexes.put(ops.get(i).offset(), i);
        }
        for (int i = 0; i < ops.size(); i++) {
            Op op = ops.get(i);
            int offset = op.offset();
            var successors = new ArrayList<Integer>();
            if (op.opcode() == Opcode.GOTO || op.conditional()) {
                successors.add(op.target());
            }
            if (op.switchBranch()) {
                int[] cases = ops.get(index(op.target())).cases();
                if (cases == null) {
                    throw new IllegalArgumentException("Invalid DEX switch at " + offset);
                }
                for (int target : cases) {
                    successors.add(offset + target);
                }
            }
            if (op.opcode() != Opcode.GOTO && op.opcode() != Opcode.THROW
                    && !op.opcode().name().startsWith("RETURN") && !op.opcode().name().endsWith("_PAYLOAD")
                    && i + 1 < ops.size()) {
                successors.add(ops.get(i + 1).offset());
            }
            successors.forEach(this::index);
            normal.put(offset, successors);
        }
        for (var region : reader.getTries()) {
            var handlers = region.getCatch();
            var targets = new ArrayList<Integer>();
            for (int target : handlers.getHandlers()) {
                targets.add(target);
            }
            if (handlers.getCatchAllHandler() >= 0) {
                targets.add(handlers.getCatchAllHandler());
            }
            targets.forEach(this::index);
            for (int i = index(region.getStartOffset());
                    i < ops.size() && ops.get(i).offset() <= region.getEndOffset(); i++) {
                exceptional.computeIfAbsent(ops.get(i).offset(), ignored -> new ArrayList<>()).addAll(targets);
            }
        }
    }

    int index(int offset) {
        var index = indexes.get(offset);
        if (index == null) {
            throw new IllegalArgumentException("Invalid DEX control flow target " + offset);
        }
        return index;
    }

    List<Integer> normal(int offset) {
        return normal.get(offset);
    }

    List<Integer> exceptional(int offset) {
        return exceptional.getOrDefault(offset, List.of());
    }

    static boolean writesRegister(int opcode) {
        // DEX groups that write the first operand. Check-cast preserves the object.
        return (opcode >= 0x01 && opcode <= 0x0d)     // moves and move-result
                || (opcode >= 0x12 && opcode <= 0x1c) // constants
                || (opcode >= 0x20 && opcode <= 0x23) // type, array, and allocation
                || (opcode >= 0x2d && opcode <= 0x31) // comparison
                || (opcode >= 0x44 && opcode <= 0x4a) // array get
                || (opcode >= 0x52 && opcode <= 0x58) // instance field get
                || (opcode >= 0x60 && opcode <= 0x66) // static field get
                || (opcode >= 0x7b && opcode <= 0xe2) // unary and binary arithmetic
                || opcode == 0xfe || opcode == 0xff;  // method handle and type constants
    }
}

class ValueFlow {
    private static final int RESULT = -1;
    private static final int EXCEPTION = -2;
    private static final int STATIC = 0x8;
    private static final String QUERY_PARAMETER = "Landroid/net/Uri;->getQueryParameter(Ljava/lang/String;)Ljava/lang/String;";
    private static final Set<String> WEBVIEW_DESTINATIONS = Set.of(
            "Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;)V",
            "Landroid/webkit/WebView;->loadUrl(Ljava/lang/String;Ljava/util/Map;)V",
            "Landroid/webkit/WebView;->postUrl(Ljava/lang/String;[B)V",
            "Landroid/webkit/WebView;->evaluateJavascript(Ljava/lang/String;Landroid/webkit/ValueCallback;)V");
    private static final Set<String> MODELED_CALLS = Set.of(
            "Ljava/lang/String;->trim()Ljava/lang/String;",
            "Ljava/lang/String;->strip()Ljava/lang/String;",
            "Ljava/lang/String;->substring(I)Ljava/lang/String;",
            "Ljava/lang/String;->substring(II)Ljava/lang/String;",
            "Ljava/lang/String;->toLowerCase()Ljava/lang/String;",
            "Ljava/lang/String;->toLowerCase(Ljava/util/Locale;)Ljava/lang/String;",
            "Ljava/lang/String;->toUpperCase()Ljava/lang/String;",
            "Ljava/lang/String;->toUpperCase(Ljava/util/Locale;)Ljava/lang/String;",
            "Ljava/util/ArrayList;->get(I)Ljava/lang/Object;",
            "Ljava/util/List;->get(I)Ljava/lang/Object;",
            "Landroid/net/Uri;->parse(Ljava/lang/String;)Landroid/net/Uri;",
            "Landroid/net/Uri;->getHost()Ljava/lang/String;",
            "Landroid/net/Uri;->getPath()Ljava/lang/String;",
            "Landroid/net/Uri;->getPathSegments()Ljava/util/List;",
            "Landroid/net/Uri;->getScheme()Ljava/lang/String;",
            "Landroid/net/Uri;->getQuery()Ljava/lang/String;",
            "Landroid/net/Uri;->getQueryParameter(Ljava/lang/String;)Ljava/lang/String;",
            "Landroid/net/Uri;->toString()Ljava/lang/String;");

    private static final int CURRENT_INTENT = -3;
    private static final String INTENT = "Landroid/content/Intent;";
    private static final String GET_INTENT = "getIntent()" + INTENT;
    private static final String SET_INTENT = "setIntent(" + INTENT + ")V";
    private static final String SET_INTENT_WITH_CALLER = "setIntent(" + INTENT + "Landroid/app/ComponentCaller;)V";

    enum Kind { READ, INPUT_SLOT, ACTIVITY, EXACT_ACTIVITY, LAUNCH, REDELIVERY, STRING }

    record Atom(Kind kind, String readId, int word) {
        static Atom read(String id) { return new Atom(Kind.READ, id, -1); }
        static Atom inputSlot(String id, int word) { return new Atom(Kind.INPUT_SLOT, id, word); }
    }

    static final Atom ACTIVITY_INSTANCE = new Atom(Kind.ACTIVITY, null, -1);
    private static final Atom EXACT_ACTIVITY = new Atom(Kind.EXACT_ACTIVITY, null, -1);
    private static final Atom LAUNCH_INTENT = new Atom(Kind.LAUNCH, null, -1);
    private static final Atom REDELIVERED_INTENT = new Atom(Kind.REDELIVERY, null, -1);
    private static final Atom EXACT_STRING = new Atom(Kind.STRING, null, -1);

    record Field(String owner, String name, String type) {
        static Field read(IFieldRef ref) {
            return new Field(ref.getParentClassType(), ref.getName(), ref.getType());
        }

        String id() {
            return owner + "->" + name + ":" + type;
        }
    }

    record Root(String component, String implementation, List<String> entry_method_ids, List<String> reachable_method_ids,
                List<String> edge_ids, List<DexStage.Callback> callbacks) {}
    record Graph(int schema_version, String apk_sha256, String traversal_status,
                 List<DexStage.GraphMethod> methods, List<DexStage.Edge> edges, List<Root> roots) {}
    record Method(DexStage.GraphMethod index, List<DexCode.Op> ops, DexCode control,
                  int parameterStart, int argumentWords, Map<Integer, Field> fields) {}
    record Use(DexCode.Op op, String role, String operation, String edge, String target, Integer word,
               List<String> reasons, Set<Atom> values) {}
    record Analysis(Set<Atom> returned, Set<Atom> storedIntent, List<Use> uses, Set<Atom> usedInputSlots) {}
    record Context(String method, List<Set<Atom>> arguments, Set<Atom> storedIntent) {}
    record CallParent(Context caller, String edge_id) {}
    record RouteCall(String edge_id, String target) {}
    record EntryPath(String entry_method, String origin, List<RouteCall> calls) {}
    record Evidence(String id, String role, String operation, String method_id, String dex_file,
                    int dex_header_offset, int instruction_offset, int file_offset, String opcode,
                    int[] registers, List<Integer> successor_offsets, List<Integer> exception_handler_offsets,
                    String edge_id, String target, Integer argument_word, List<String> reasons) {}
    record LocatedUse(String method, int offset, String operation, String edge, String target, Integer word) {}
    record RootTrace(String component, List<String> evidence_ids, List<EntryPath> entry_paths) {}
    record Trace(String read_id, List<RootTrace> roots) {}
    record Coverage(String component, List<String> entry_method_ids, int reachable_methods,
                    int mapped_call_sites, List<String> unresolved_edge_ids,
                    List<DexStage.Callback> unresolved_callbacks) {}
    record Guard(String edge_id, boolean outcome) {}
    record ReportCall(String query_parameter, List<Guard> guards) {}
    record Artifact(int schema_version, String apk_sha256, String scope, List<Trace> traces, List<Evidence> evidence,
                    List<Coverage> root_coverage, List<String> limitations, Map<String, ReportCall> report_calls) {}

    private final JsonObject inventory;
    private final Graph graph;
    private final InputDiscovery.Artifact reads;
    private final Map<String, DexStage.GraphMethod> indexes = new LinkedHashMap<>();
    private final Map<String, Map<Integer, DexStage.Edge>> sites = new HashMap<>();
    private final Map<String, DexStage.Edge> edges = new HashMap<>();
    private final Map<String, Map<Integer, InputDiscovery.Read>> sources = new HashMap<>();
    private final Map<String, Method> methods = new LinkedHashMap<>();
    private final Map<String, String> parents = new HashMap<>();
    private final Map<String, List<String>> implementedInterfaces = new HashMap<>();
    private final Set<Field> declaredFields = new HashSet<>();
    private final Map<String, List<String>> callers = new HashMap<>();
    private final Set<String> intentReaders = new HashSet<>();
    private final Set<String> intentWriters = new HashSet<>();
    private final Map<Field, Set<String>> fieldReaders = new HashMap<>();

    ValueFlow(JsonObject inventory, Path graph, JsonObject reads, List<String> selectedRoots) throws IOException {
        this.inventory = inventory;
        var loadedGraph = readGraph(graph);
        this.graph = selectedRoots.isEmpty() ? loadedGraph : selectRoots(loadedGraph, new HashSet<>(selectedRoots));
        this.reads = DexStage.JSON.fromJson(reads, InputDiscovery.Artifact.class);
        String hash = DexStage.string(inventory, "apk_sha256");
        if (hash == null || !hash.equals(this.graph.apk_sha256()) || !hash.equals(this.reads.apk_sha256())
                || inventory.get("schema_version").getAsInt() != 1
                || this.graph.schema_version() != 1 || this.reads.schema_version() != 1) {
            throw new IllegalArgumentException("Expected version 1 artifacts with matching APK SHA-256 values");
        }
        if (!"complete".equals(this.graph.traversal_status())) {
            throw new IllegalArgumentException("Value flow requires a completed call graph");
        }
        indexEvidence();
    }

    private static Graph readGraph(Path path) throws IOException {
        // Method and edge IDs recur in dispatch targets and in every root that reaches them.
        var strings = new HashMap<String, String>();
        var adapter = DexStage.JSON.getAdapter(String.class);
        var graphJson = DexStage.JSON.newBuilder().registerTypeAdapter(String.class, new TypeAdapter<String>() {
            @Override
            public String read(JsonReader reader) throws IOException {
                String value = adapter.read(reader);
                if (value == null) return null;
                String existing = strings.putIfAbsent(value, value);
                return existing == null ? value : existing;
            }

            @Override
            public void write(JsonWriter writer, String value) throws IOException {
                adapter.write(writer, value);
            }
        }).create();
        try (var reader = Files.newBufferedReader(path)) {
            return graphJson.fromJson(reader, Graph.class);
        }
    }

    private static Graph selectRoots(Graph graph, Set<String> selected) {
        var roots = graph.roots().stream().filter(root -> selected.contains(root.component())).toList();
        var methods = roots.stream().flatMap(root -> root.reachable_method_ids().stream()).collect(java.util.stream.Collectors.toSet());
        var edges = roots.stream().flatMap(root -> root.edge_ids().stream()).collect(java.util.stream.Collectors.toSet());
        return new Graph(graph.schema_version(), graph.apk_sha256(), graph.traversal_status(),
                graph.methods().stream().filter(method -> methods.contains(method.id())).toList(),
                graph.edges().stream().filter(edge -> edges.contains(edge.id())).toList(), roots);
    }

    private void indexEvidence() {
        for (var method : graph.methods()) {
            if (indexes.put(method.id(), method) != null) {
                throw new IllegalArgumentException("Duplicate call graph method " + method.id());
            }
        }
        for (var edge : graph.edges()) {
            int offset = edge.site().instruction_offset();
            if (edges.put(edge.id(), edge) != null || !indexes.containsKey(edge.caller())
                    || !indexes.keySet().containsAll(edge.targets())
                    || sites.computeIfAbsent(edge.caller(), ignored -> new HashMap<>()).put(offset, edge) != null) {
                throw new IllegalArgumentException("Invalid call graph edge " + edge.id());
            }
        }
        var rootNames = new HashSet<String>();
        var methodRoots = new HashMap<String, List<String>>();
        var coveredEdges = new HashSet<String>();
        for (var root : graph.roots()) {
            var reachable = new HashSet<>(root.reachable_method_ids());
            var rootEdges = new HashSet<>(root.edge_ids());
            if (!rootNames.add(root.component()) || !indexes.keySet().containsAll(reachable)
                    || !reachable.containsAll(root.entry_method_ids()) || !edges.keySet().containsAll(rootEdges)
                    || reachable.size() != root.reachable_method_ids().size()
                    || rootEdges.size() != root.edge_ids().size()) {
                throw new IllegalArgumentException("Invalid call graph coverage for " + root.component());
            }
            for (String method : root.reachable_method_ids()) {
                methodRoots.computeIfAbsent(method, ignored -> new ArrayList<>()).add(root.component());
                for (var edge : sites.getOrDefault(method, Map.of()).values()) {
                    if (!rootEdges.remove(edge.id()) || !reachable.containsAll(edge.targets())) {
                        throw new IllegalArgumentException("Incomplete call graph edge coverage for " + root.component());
                    }
                }
            }
            var visited = new HashSet<>(root.entry_method_ids());
            var pending = new ArrayDeque<>(root.entry_method_ids());
            while (!pending.isEmpty()) {
                for (var edge : sites.getOrDefault(pending.removeFirst(), Map.of()).values()) {
                    for (String target : edge.targets()) {
                        if (visited.add(target)) {
                            pending.add(target);
                        }
                    }
                }
            }
            if (!rootEdges.isEmpty() || !visited.equals(reachable)) {
                throw new IllegalArgumentException("Unreachable call graph methods or edges for " + root.component());
            }
            coveredEdges.addAll(root.edge_ids());
        }
        if (!methodRoots.keySet().equals(indexes.keySet()) || !coveredEdges.equals(edges.keySet())) {
            throw new IllegalArgumentException("Call graph contains methods or edges outside its roots");
        }
        var seen = new HashSet<String>();
        for (var read : reads.reads()) {
            var expectedRoots = read.roots().stream().filter(rootNames::contains).toList();
            if (expectedRoots.isEmpty()) {
                continue;
            }
            var method = indexes.get(read.method_id());
            var edge = edges.get(read.edge_id());
            if (method == null || edge == null || !edge.caller().equals(method.id())
                    || !method.dex_file().equals(read.dex_file())
                    || method.dex_header_offset() != read.dex_header_offset()
                    || edge.site().instruction_offset() != read.instruction_offset()
                    || edge.site().file_offset() != read.file_offset()
                    || read.getter() == null || !read.getter().equals(edge.site().target_method())
                    || !methodRoots.getOrDefault(read.method_id(), List.of()).equals(expectedRoots)
                    || read.id() == null || !seen.add(read.id())
                    || sources.computeIfAbsent(method.id(), ignored -> new HashMap<>())
                            .put(read.instruction_offset(), read) != null) {
                throw new IllegalArgumentException("Invalid input read reference " + read.id());
            }
        }
    }

    Artifact scan(String apk) throws IOException {
        loadMethods(apk);
        if (!reads.reads().isEmpty()) {
            indexImplicitTransfers();
        }
        return artifact();
    }

    private void loadMethods(String apk) throws IOException {
        var found = new HashSet<String>();
        DexStage.visitClasses(apk, inventory, true, (file, slot, header, klass) -> {
            String type = klass.getType();
            if (parents.containsKey(type)) {
                return;
            }
            parents.put(type, klass.getSuperType());
            if (!klass.getInterfacesTypes().isEmpty()) {
                implementedInterfaces.put(type, List.copyOf(klass.getInterfacesTypes()));
            }
            klass.visitFieldsAndMethods(field -> declaredFields.add(Field.read(field)), method -> {
                var ref = method.getMethodRef();
                String id = type + "->" + DexStage.signature(ref);
                var index = indexes.get(id);
                if (index == null) {
                    return;
                }
                var reader = method.getCodeReader();
                if (!found.add(id) || !file.equals(index.dex_file()) || header != index.dex_header_offset()
                        || method.getAccessFlags() != index.access_flags() || (reader != null) != index.has_code()) {
                    throw new IllegalArgumentException("Mismatched DEX method " + id);
                }
                if (reader != null) {
                    methods.put(id, decode(index, ref, reader));
                } else if (sites.containsKey(id)) {
                    throw new IllegalArgumentException("Call graph has edges for a method without code " + id);
                }
            });
        });
        if (!found.equals(indexes.keySet())) {
            throw new IllegalArgumentException("Call graph references methods absent from canonical DEX");
        }
    }

    private Method decode(DexStage.GraphMethod method, IMethodRef ref, ICodeReader reader) {
        String id = method.id();
        var edgesByOffset = sites.getOrDefault(id, Map.of());
        var remaining = new HashSet<>(edgesByOffset.keySet());
        var ops = new ArrayList<DexCode.Op>();
        var fields = new HashMap<Integer, Field>();
        reader.visitInstructions(insn -> {
            insn.decode();
            var op = DexCode.Op.read(insn);
            ops.add(op);
            if (op.invoke()) {
                var edge = edgesByOffset.get(op.offset());
                if (edge == null) {
                    throw new IllegalArgumentException("Missing call graph edge at " + id + "@" + op.offset());
                }
                remaining.remove(op.offset());
                verifyInvoke(method, edge, insn, op);
            } else if (insn.getIndexType() == InsnIndexType.FIELD_REF) {
                fields.put(op.offset(), Field.read(insn.getIndexAsField()));
            }
        });
        if (!remaining.isEmpty()) {
            throw new IllegalArgumentException("Call graph edges absent from DEX for " + id);
        }
        int argumentWords = (method.access_flags() & STATIC) == 0 ? 1 : 0;
        for (String type : ref.getArgTypes()) {
            argumentWords += type.equals("D") || type.equals("J") ? 2 : 1;
        }
        int start = reader.getRegistersCount() - argumentWords;
        if (start < 0 || ops.isEmpty()) {
            throw new IllegalArgumentException("Invalid DEX method code for " + id);
        }
        return new Method(method, ops, new DexCode(ops, reader), start, argumentWords, fields);
    }

    private static void verifyInvoke(DexStage.GraphMethod method, DexStage.Edge edge, InsnData insn,
                                     DexCode.Op op) {
        var site = edge.site();
        String target = null;
        Integer callSite = null;
        if (insn.getIndexType() == InsnIndexType.METHOD_REF) {
            var callee = insn.getIndexAsMethod();
            String signature = DexStage.signature(callee);
            target = callee.getParentClassType() + "->" + signature;
        } else if (insn.getIndexType() == InsnIndexType.CALL_SITE) {
            callSite = insn.getIndex();
        }
        if (!method.dex_file().equals(site.dex_file()) || op.fileOffset() != site.file_offset()
                || !op.mnemonic().equals(site.opcode()) || !Objects.equals(target, site.target_method())
                || !Objects.equals(callSite, site.call_site_index())) {
            throw new IllegalArgumentException("Mismatched call site " + edge.id());
        }
    }

    private void indexImplicitTransfers() {
        for (var edge : graph.edges()) {
            for (String target : edge.targets()) {
                callers.computeIfAbsent(target, ignored -> new ArrayList<>()).add(edge.caller());
            }
        }
        for (var edge : graph.edges()) {
            String operation = activityIntentOperation(edge);
            if (GET_INTENT.equals(operation)) addAncestors(edge.caller(), intentReaders);
            if (SET_INTENT.equals(operation) || SET_INTENT_WITH_CALLER.equals(operation)) {
                addAncestors(edge.caller(), intentWriters);
            }
        }
        for (var method : methods.values()) {
            for (var op : method.ops()) {
                if (op.opcode() == Opcode.IGET || op.opcode() == Opcode.SGET) {
                    var field = resolve(method.fields().get(op.offset()));
                    if (field != null) {
                        fieldReaders.computeIfAbsent(field, ignored -> new LinkedHashSet<>()).add(method.index().id());
                    }
                }
            }
        }
    }

    private void addAncestors(String method, Set<String> seen) {
        var pending = new ArrayDeque<String>();
        if (seen.add(method)) pending.add(method);
        while (!pending.isEmpty()) {
            for (String caller : callers.getOrDefault(pending.removeFirst(), List.of())) {
                if (seen.add(caller)) pending.add(caller);
            }
        }
    }

    private String activityIntentOperation(DexStage.Edge edge) {
        String reference = edge.site().target_method();
        if (reference == null) return null;
        int separator = reference.indexOf("->");
        if (separator < 0) return null;
        String signature = reference.substring(separator + 2);
        if (!GET_INTENT.equals(signature) && !SET_INTENT.equals(signature)
                && !SET_INTENT_WITH_CALLER.equals(signature)) return null;
        var seen = new HashSet<String>();
        for (String owner = reference.substring(0, separator); owner != null && seen.add(owner);
                owner = parents.get(owner)) {
            if (InputDiscovery.FRAMEWORK_ACTIVITIES.contains(owner)) return signature;
        }
        return null;
    }

    private static boolean carriesIntent(Set<Atom> values) {
        return values.contains(LAUNCH_INTENT) || values.contains(REDELIVERED_INTENT);
    }

    private Set<String> interfaceAncestors(Iterable<String> types) {
        var pending = new ArrayDeque<String>();
        types.forEach(pending::add);
        var interfaces = new HashSet<String>();
        while (!pending.isEmpty()) {
            String owner = pending.removeFirst();
            if (interfaces.add(owner)) pending.addAll(implementedInterfaces.getOrDefault(owner, List.of()));
        }
        return interfaces;
    }

    private class ActivityDispatch {
        final List<String> classes = new ArrayList<>();
        final Set<String> interfaces;
        final boolean reachesFramework;
        final Map<String, List<String>> targetsByEdge = new HashMap<>();

        ActivityDispatch(String implementation) {
            String type = implementation == null ? null : "L" + implementation.replace('.', '/') + ";";
            var directInterfaces = new ArrayList<String>();
            var seen = new HashSet<String>();
            for (; type != null && parents.containsKey(type) && seen.add(type); type = parents.get(type)) {
                classes.add(type);
                directInterfaces.addAll(implementedInterfaces.getOrDefault(type, List.of()));
            }
            interfaces = interfaceAncestors(directInterfaces);
            reachesFramework = type != null && InputDiscovery.FRAMEWORK_ACTIVITIES.contains(type);
        }

        List<String> targets(DexStage.Edge edge) {
            if (edge.targets().isEmpty() || edge.site().target_method() == null) return edge.targets();
            return targetsByEdge.computeIfAbsent(edge.id(), ignored -> resolve(edge));
        }

        boolean canReturnActivity(String signature) {
            String type = signature.substring(signature.indexOf(')') + 1);
            return type.equals("Ljava/lang/Object;") || classes.contains(type) || interfaces.contains(type)
                    || InputDiscovery.FRAMEWORK_ACTIVITIES.contains(type);
        }

        boolean supportsDeclaredOwner(DexStage.Edge edge) {
            String reference = edge.site().target_method();
            if (!reachesFramework || reference == null) return true;
            String owner = reference.substring(0, reference.indexOf("->"));
            return !parents.containsKey(owner) || classes.contains(owner) || interfaces.contains(owner);
        }

        private List<String> resolve(DexStage.Edge edge) {
            if (!supportsDeclaredOwner(edge)) return List.of();
            String reference = edge.site().target_method();
            String signature = reference.substring(reference.indexOf("->"));
            for (String owner : classes) {
                String target = owner + signature;
                if (indexes.containsKey(target) && edge.targets().contains(target)) return List.of(target);
            }
            if (!reachesFramework) return edge.targets();
            var defaults = new ArrayList<String>();
            var shadowed = new HashSet<String>();
            for (String target : edge.targets()) {
                String owner = target.substring(0, target.indexOf("->"));
                if (interfaces.contains(owner)) {
                    defaults.add(target);
                    shadowed.addAll(interfaceAncestors(implementedInterfaces.getOrDefault(owner, List.of())));
                }
            }
            defaults.removeIf(target -> shadowed.contains(target.substring(0, target.indexOf("->"))));
            return List.copyOf(defaults);
        }
    }

    private class Focus {
        final ActivityDispatch activityDispatch;
        final Map<Field, Set<Atom>> fields = new HashMap<>();
        final Set<String> readsTrackedField = new HashSet<>();
        final Map<Context, Analysis> results = new LinkedHashMap<>();
        final Map<Context, CallParent> parents = new LinkedHashMap<>();
        final Map<Context, Set<Context>> dependents = new HashMap<>();
        final Set<Context> pending = new LinkedHashSet<>();

        Focus(ActivityDispatch activityDispatch) {
            this.activityDispatch = activityDispatch;
        }

        void run(Context entry) {
            parents.put(entry, null);
            pending.add(entry);
            while (!pending.isEmpty()) {
                var context = pending.iterator().next();
                pending.remove(context);
                var next = analyze(methods.get(context.method()), context, this);
                var previous = results.put(context, next);
                if (previous == null || !next.returned().equals(previous.returned())
                        || !next.storedIntent().equals(previous.storedIntent())
                        || !next.usedInputSlots().equals(previous.usedInputSlots())) {
                    pending.addAll(dependents.getOrDefault(context, Set.of()));
                }
            }
        }

        void resetCalls() {
            parents.clear();
            results.clear();
            dependents.clear();
        }

        Context invoke(Context caller, DexStage.Edge edge, String target, DexCode.Op op,
                       Map<Integer, Set<Atom>> state) {
            var method = methods.get(target);
            if (method == null || method.argumentWords() != op.regs().length) return null;
            var arguments = new ArrayList<Set<Atom>>();
            boolean relevant = readsTrackedField.contains(target);
            for (int word = 0; word < op.regs().length; word++) {
                var argument = values(state, op.regs()[word]);
                if (word == 0 && argument.contains(ACTIVITY_INSTANCE) && isVirtualDispatch(op)
                        && !activityDispatch.targets(edge).contains(target)) {
                    // An alternate receiver may take this call, but it does not own the current Intent.
                    var alternate = new HashSet<>(argument);
                    alternate.remove(ACTIVITY_INSTANCE);
                    alternate.remove(EXACT_ACTIVITY);
                    argument = alternate;
                }
                relevant |= argument.stream().anyMatch(atom -> atom.kind() != Kind.ACTIVITY
                            && atom.kind() != Kind.EXACT_ACTIVITY && atom.kind() != Kind.STRING)
                        || (argument.contains(ACTIVITY_INSTANCE)
                            && (intentReaders.contains(target) || intentWriters.contains(target)
                                || activityDispatch.canReturnActivity(method.index().signature())));
                arguments.add(withoutInputSlots(argument));
            }
            if (!relevant) return null;
            var callee = new Context(target, List.copyOf(arguments), withoutInputSlots(values(state, CURRENT_INTENT)));
            if (!parents.containsKey(callee)) {
                parents.put(callee, new CallParent(caller, edge.id()));
                pending.add(callee);
            }
            dependents.computeIfAbsent(callee, ignored -> new LinkedHashSet<>()).add(caller);
            return callee;
        }

        Set<Atom> fieldValues(Method method, DexCode.Op op, Map<Integer, Set<Atom>> state) {
            var field = resolve(method.fields().get(op.offset()));
            if (field == null || !supportedField(op, state)) return Set.of();
            var value = fields.getOrDefault(field, Set.of());
            if (!field.type().equals("Ljava/lang/String;")) return value;
            var typed = new HashSet<>(value);
            typed.add(EXACT_STRING);
            return typed;
        }

        void storeField(Field field, Set<Atom> value) {
            var stored = new HashSet<>(withoutInputSlots(value));
            stored.remove(EXACT_STRING);
            stored.remove(EXACT_ACTIVITY);
            if (stored.isEmpty()) return;
            var previous = fields.getOrDefault(field, Set.of());
            if (previous.containsAll(stored)) return;
            var joined = new HashSet<>(previous);
            joined.addAll(stored);
            fields.put(field, Set.copyOf(joined));
            for (String reader : fieldReaders.getOrDefault(field, Set.of())) {
                addAncestors(reader, readsTrackedField);
            }
            pending.addAll(parents.keySet());
        }

        EntryPath path(Context context, String origin) {
            var path = new ArrayDeque<RouteCall>();
            for (CallParent parent = parents.get(context); parent != null; parent = parents.get(context)) {
                path.addFirst(new RouteCall(parent.edge_id(), context.method()));
                context = parent.caller();
            }
            return new EntryPath(context.method(), origin, List.copyOf(path));
        }
    }

    private static Set<Atom> withoutInputSlots(Set<Atom> atoms) {
        for (var atom : atoms) {
            if (atom.kind() == Kind.INPUT_SLOT) {
                var value = new HashSet<>(atoms);
                value.removeIf(valueAtom -> valueAtom.kind() == Kind.INPUT_SLOT);
                return Set.copyOf(value);
            }
        }
        return Set.copyOf(atoms);
    }

    private static boolean supportedField(DexCode.Op op, Map<Integer, Set<Atom>> state) {
        return op.opcode() == Opcode.SGET || op.opcode() == Opcode.SPUT
                || values(state, op.regs()[1]).contains(ACTIVITY_INSTANCE);
    }

    private Analysis analyze(Method method, Context context, Focus focus) {
        var states = new HashMap<Integer, Map<Integer, Set<Atom>>>();
        var pending = new ArrayDeque<Integer>();
        var initial = new HashMap<Integer, Set<Atom>>();
        for (int word = 0; word < context.arguments().size(); word++) {
            var argument = context.arguments().get(word);
            var tagged = new HashSet<>(argument);
            for (var value : argument) {
                if (value.kind() == Kind.READ) tagged.add(Atom.inputSlot(value.readId(), word));
            }
            assign(initial, method.parameterStart() + word, tagged);
        }
        assign(initial, CURRENT_INTENT, context.storedIntent());
        merge(0, initial, states, pending);
        while (!pending.isEmpty()) {
            int offset = pending.removeFirst();
            var op = method.ops().get(method.control().index(offset));
            var before = states.get(offset);
            var after = transfer(method, op, before, context, focus);
            for (int next : method.control().normal(offset)) {
                merge(next, after, states, pending);
            }
            if (!method.control().exceptional(offset).isEmpty()) {
                var handler = new HashMap<>(before);
                handler.remove(RESULT);
                handler.remove(EXCEPTION);
                if (op.opcode() == Opcode.THROW) {
                    assign(handler, EXCEPTION, values(before, op.regs()[0]));
                }
                for (int next : method.control().exceptional(offset)) {
                    merge(next, handler, states, pending);
                }
            }
        }
        var returned = new HashSet<Atom>();
        var storedIntent = new HashSet<Atom>();
        var uses = new ArrayList<Use>();
        for (var op : method.ops()) {
            var state = states.get(op.offset());
            if (state != null) {
                collect(method, op, state, returned, uses, context, focus);
                if (op.opcode().name().startsWith("RETURN")) {
                    storedIntent.addAll(values(state, CURRENT_INTENT));
                }
            }
        }
        var usedInputSlots = new HashSet<Atom>();
        for (var use : uses) {
            if (use.operation().equals("assignment")) continue;
            for (var atom : use.values()) {
                if (atom.kind() == Kind.INPUT_SLOT) usedInputSlots.add(atom);
            }
        }
        return new Analysis(Set.copyOf(returned), Set.copyOf(storedIntent), List.copyOf(uses),
                Set.copyOf(usedInputSlots));
    }

    private static void merge(int offset, Map<Integer, Set<Atom>> incoming,
                              Map<Integer, Map<Integer, Set<Atom>>> states, ArrayDeque<Integer> pending) {
        var current = states.get(offset);
        if (current == null) {
            states.put(offset, new HashMap<>(incoming));
            pending.add(offset);
            return;
        }
        boolean changed = false;
        for (var entry : current.entrySet()) {
            var joined = retainExactTypes(entry.getValue(), values(incoming, entry.getKey()));
            if (joined != entry.getValue()) {
                entry.setValue(joined);
                changed = true;
            }
        }
        for (var entry : incoming.entrySet()) {
            var previous = current.get(entry.getKey());
            var added = retainExactTypes(entry.getValue(), previous == null ? Set.of() : previous);
            if (added.isEmpty() || (previous != null && previous.containsAll(added))) continue;
            if (previous != null) {
                var joined = new HashSet<>(previous);
                joined.addAll(added);
                added = joined;
            }
            current.put(entry.getKey(), added);
            changed = true;
        }
        if (changed) {
            pending.add(offset);
        }
    }

    private static Set<Atom> retainExactTypes(Set<Atom> values, Set<Atom> other) {
        boolean dropString = values.contains(EXACT_STRING) && !other.contains(EXACT_STRING);
        boolean dropActivity = values.contains(EXACT_ACTIVITY) && !other.contains(EXACT_ACTIVITY);
        if (!dropString && !dropActivity) return values;
        var common = new HashSet<>(values);
        if (dropString) common.remove(EXACT_STRING);
        if (dropActivity) common.remove(EXACT_ACTIVITY);
        return common;
    }

    private Map<Integer, Set<Atom>> transfer(Method method, DexCode.Op op, Map<Integer, Set<Atom>> before,
                                            Context context, Focus focus) {
        var after = new HashMap<>(before);
        after.remove(RESULT);
        after.remove(EXCEPTION);
        int[] regs = op.regs();
        if (op.invoke()) {
            var edge = edge(method, op);
            var targets = candidateTargets(edge, op, before, focus);
            var receiver = regs.length == 0 ? Set.<Atom>of() : values(before, regs[0]);
            boolean frameworkTarget = receiver.contains(ACTIVITY_INSTANCE) && (isVirtualDispatch(op)
                    ? focus.activityDispatch.supportsDeclaredOwner(edge) && focus.activityDispatch.targets(edge).isEmpty()
                    : targets.isEmpty());
            String operation = frameworkTarget ? activityIntentOperation(edge) : null;
            boolean setsIntent = SET_INTENT.equals(operation) || SET_INTENT_WITH_CALLER.equals(operation);
            if (GET_INTENT.equals(operation)) {
                var result = new HashSet<>(values(before, CURRENT_INTENT));
                if (!targets.isEmpty()) result.addAll(invokeResult(method, op, before, context, focus, targets));
                assign(after, RESULT, result);
            } else if (setsIntent && receiver.contains(EXACT_ACTIVITY)) {
                assign(after, CURRENT_INTENT, values(before, regs[1]));
            } else {
                var result = invokeResult(method, op, before, context, focus, targets);
                assign(after, RESULT, result);
                if (targets.stream().anyMatch(intentWriters::contains)) {
                    var stored = new HashSet<Atom>();
                    if (!edge.unresolved().isEmpty()) stored.addAll(values(before, CURRENT_INTENT));
                    for (String target : targets) {
                        if (!intentWriters.contains(target)) {
                            stored.addAll(values(before, CURRENT_INTENT));
                        } else {
                            var callee = focus.invoke(context, edge, target, op, before);
                            if (callee == null) {
                                stored.addAll(values(before, CURRENT_INTENT));
                            } else if (focus.results.containsKey(callee)) {
                                stored.addAll(atCaller(focus.results.get(callee).storedIntent(), op, before));
                            }
                        }
                    }
                    assign(after, CURRENT_INTENT, stored);
                }
                if (setsIntent) {
                    var stored = new HashSet<>(values(after, CURRENT_INTENT));
                    stored.addAll(values(before, regs[1]));
                    assign(after, CURRENT_INTENT, stored);
                }
            }
        } else if (op.opcode() == Opcode.MOVE_RESULT) {
            writeRegister(after, op, values(before, RESULT));
        } else if (op.opcode() == Opcode.MOVE_EXCEPTION) {
            writeRegister(after, op, values(before, EXCEPTION));
        } else if (isMove(op)) {
            writeRegister(after, op, values(before, regs[1]));
        } else if (op.opcode() == Opcode.CONST_STRING) {
            writeRegister(after, op, Set.of(EXACT_STRING));
        } else if (op.opcode() == Opcode.IGET || op.opcode() == Opcode.SGET) {
            writeRegister(after, op, focus.fieldValues(method, op, before));
        } else if (isDerived(op)) {
            var derived = operands(op, before, operandStart(op));
            derived.remove(EXACT_STRING);
            derived.remove(EXACT_ACTIVITY);
            writeRegister(after, op, derived);
        } else if (op.opcode() == Opcode.UNKNOWN) {
            after.clear();
            assign(after, CURRENT_INTENT, values(before, CURRENT_INTENT));
        } else if (regs.length > 0 && DexCode.writesRegister(op.raw())) {
            writeRegister(after, op, Set.of());
        }
        return after;
    }

    private static boolean isMove(DexCode.Op op) {
        return op.opcode() == Opcode.MOVE || op.opcode() == Opcode.MOVE_OBJECT || op.opcode() == Opcode.MOVE_WIDE;
    }

    private static boolean isDerived(DexCode.Op op) {
        int opcode = op.raw();
        // Reference type checks, array reads and length, comparisons, conversions, and arithmetic.
        return opcode == 0x20 || opcode == 0x21 || (opcode >= 0x2d && opcode <= 0x31)
                || (opcode >= 0x44 && opcode <= 0x4a) || (opcode >= 0x7b && opcode <= 0xe2);
    }

    private static int operandStart(DexCode.Op op) {
        // The destination of two-address arithmetic is also an input.
        return DexCode.writesRegister(op.raw()) && (op.raw() < 0xb0 || op.raw() > 0xcf) ? 1 : 0;
    }

    private static Set<Atom> values(Map<Integer, Set<Atom>> state, int register) {
        return state.getOrDefault(register, Set.of());
    }

    private static void assign(Map<Integer, Set<Atom>> state, int register, Set<Atom> value) {
        if (value.isEmpty()) {
            state.remove(register);
        } else {
            state.put(register, value);
        }
    }

    private static void writeRegister(Map<Integer, Set<Atom>> state, DexCode.Op op, Set<Atom> value) {
        int register = op.regs()[0];
        assign(state, register, value);
        // Wide values are represented at the first register of their pair.
        if (writesWide(op)) {
            state.remove(register + 1);
        }
    }

    private static boolean writesWide(DexCode.Op op) {
        return op.mnemonic().contains("-wide")
                || op.mnemonic().endsWith("-to-long") || op.mnemonic().endsWith("-to-double")
                || op.raw() == 0x7d || op.raw() == 0x7e || op.raw() == 0x80
                || (op.raw() >= 0x9b && op.raw() <= 0xa5) || (op.raw() >= 0xab && op.raw() <= 0xaf)
                || (op.raw() >= 0xbb && op.raw() <= 0xc5) || (op.raw() >= 0xcb && op.raw() <= 0xcf);
    }

    private Field resolve(Field reference) {
        if (reference == null) {
            return null;
        }
        var visited = new HashSet<String>();
        for (String owner = reference.owner(); owner != null && visited.add(owner); owner = parents.get(owner)) {
            var field = new Field(owner, reference.name(), reference.type());
            if (declaredFields.contains(field)) {
                return field;
            }
        }
        return null;
    }

    private InputDiscovery.Read source(Method method, DexCode.Op op) {
        return sources.getOrDefault(method.index().id(), Map.of()).get(op.offset());
    }

    private DexStage.Edge edge(Method method, DexCode.Op op) {
        return sites.get(method.index().id()).get(op.offset());
    }

    private InputDiscovery.Read qualifiedRead(Method method, DexCode.Op op, Map<Integer, Set<Atom>> before) {
        var read = source(method, op);
        return read != null && carriesIntent(values(before, op.regs()[0])) ? read : null;
    }

    private Set<Atom> invokeResult(Method method, DexCode.Op op, Map<Integer, Set<Atom>> before,
                                   Context context, Focus focus, List<String> targets) {
        var result = new HashSet<Atom>();
        var read = qualifiedRead(method, op, before);
        if (read != null) {
            result.add(Atom.read(read.id()));
            if (read.getter().endsWith(")Landroid/os/Bundle;")) {
                result.addAll(values(before, op.regs()[0]));
            }
        }
        var edge = edge(method, op);
        if (isModeled(edge)) {
            result.addAll(operands(op, before, 0));
            result.remove(EXACT_STRING);
        }
        for (String target : targets) {
            var callee = focus.invoke(context, edge, target, op, before);
            var summary = focus.results.get(callee);
            if (summary != null) {
                result.addAll(atCaller(summary.returned(), op, before));
            }
        }
        // The declared return type is final. Other reference types can have APK implementations.
        String reference = edge.site().target_method();
        result.remove(EXACT_STRING);
        // A union of return values does not prove that every result is the activity instance.
        result.remove(EXACT_ACTIVITY);
        if (reference != null && reference.endsWith(")Ljava/lang/String;")) result.add(EXACT_STRING);
        return result;
    }

    private static boolean isVirtualDispatch(DexCode.Op op) {
        return op.mnemonic().startsWith("invoke-virtual") || op.mnemonic().startsWith("invoke-interface");
    }

    private static List<String> candidateTargets(DexStage.Edge edge, DexCode.Op op, Map<Integer, Set<Atom>> state,
                                                  Focus focus) {
        if (!isVirtualDispatch(op) || op.regs().length == 0) return edge.targets();
        var receiver = values(state, op.regs()[0]);
        if (receiver.contains(EXACT_STRING)) {
            // A platform String cannot dispatch to an APK's implementation of CharSequence or Object.
            return List.of();
        }
        if (receiver.contains(EXACT_ACTIVITY)) return focus.activityDispatch.targets(edge);
        return edge.targets();
    }

    private static boolean isModeled(DexStage.Edge edge) {
        var target = edge.site().target_method();
        return target != null && MODELED_CALLS.contains(target);
    }

    private static Set<Atom> atCaller(Set<Atom> values, DexCode.Op op, Map<Integer, Set<Atom>> state) {
        var result = new HashSet<>(withoutInputSlots(values));
        for (var value : values) {
            if (value.kind() != Kind.INPUT_SLOT) continue;
            for (var callerValue : values(state, op.regs()[value.word()])) {
                if (callerValue.kind() == Kind.INPUT_SLOT && callerValue.readId().equals(value.readId())) {
                    result.add(callerValue);
                }
            }
        }
        return result;
    }

    private void collect(Method method, DexCode.Op op, Map<Integer, Set<Atom>> state, Set<Atom> returned,
                         List<Use> uses, Context context, Focus focus) {
        int[] regs = op.regs();
        if (op.invoke()) {
            collectCall(method, op, state, uses, context, focus);
        } else if (op.opcode() == Opcode.RETURN) {
            var value = values(state, regs[0]);
            returned.addAll(value);
            add(uses, op, "forwarding", "return", null, null, null, List.of(), value);
        } else if (op.opcode() == Opcode.IPUT || op.opcode() == Opcode.SPUT) {
            var value = values(state, regs[0]);
            Field reference = method.fields().get(op.offset());
            Field field = resolve(reference);
            if (field != null && supportedField(op, state)) {
                add(uses, op, "forwarding", "field_write", null, field.id(), null, List.of(), value);
                focus.storeField(field, value);
            } else {
                add(uses, op, "boundary", "field_write", null, reference == null ? null : reference.id(),
                        null, List.of("unresolved_field_instance"), value);
            }
            if (op.opcode() == Opcode.IPUT) {
                add(uses, op, "consumer", "field_receiver", null, reference == null ? null : reference.id(),
                        null, List.of(), values(state, regs[1]));
            }
        } else if (op.opcode() == Opcode.IGET || op.opcode() == Opcode.SGET) {
            Field reference = method.fields().get(op.offset());
            Field field = resolve(reference);
            if (field != null) {
                add(uses, op, "forwarding", "field_read", null, field.id(), null, List.of(),
                        focus.fieldValues(method, op, state));
            }
            if (op.opcode() == Opcode.IGET) {
                add(uses, op, "consumer", "field_receiver", null, reference == null ? null : reference.id(),
                        null, List.of(), values(state, regs[1]));
            }
        } else if (isMove(op) || op.opcode() == Opcode.MOVE_RESULT) {
            int register = isMove(op) ? regs[1] : RESULT;
            add(uses, op, "forwarding", "assignment", null, null, null, List.of(), values(state, register));
        } else if (op.opcode() == Opcode.MOVE_EXCEPTION) {
            add(uses, op, "forwarding", "caught_exception", null, null, null, List.of(), values(state, EXCEPTION));
        } else if (isDerived(op)) {
            add(uses, op, "forwarding", "derived_instruction", null, null, null, List.of(),
                    operands(op, state, operandStart(op)));
        } else if (op.conditional() || op.switchBranch() || op.opcode() == Opcode.CHECK_CAST
                || op.opcode() == Opcode.THROW || op.opcode() == Opcode.MONITOR_ENTER
                || op.opcode() == Opcode.MONITOR_EXIT) {
            var value = operands(op, state, 0);
            add(uses, op, "consumer", "instruction", null, null, null, List.of(), value);
            if (op.opcode() == Opcode.THROW) {
                add(uses, op, "boundary", "exception_escape", null, null, null,
                        List.of("interprocedural_exception"), value);
            }
        } else if (op.opcode() == Opcode.UNKNOWN) {
            var all = new HashSet<Atom>();
            state.values().forEach(all::addAll);
            add(uses, op, "boundary", "instruction", null, null, null, List.of("unknown_opcode"), all);
        } else {
            add(uses, op, "boundary", "instruction", null, null, null,
                    List.of("unsupported_value_operation"), operands(op, state, operandStart(op)));
        }
    }

    private void collectCall(Method method, DexCode.Op op, Map<Integer, Set<Atom>> state,
                             List<Use> uses, Context context, Focus focus) {
        var edge = edge(method, op);
        var read = qualifiedRead(method, op, state);
        if (read != null) {
            var origin = new HashSet<Atom>();
            origin.add(Atom.read(read.id()));
            var receiver = values(state, op.regs()[0]);
            if (receiver.contains(LAUNCH_INTENT)) origin.add(LAUNCH_INTENT);
            if (receiver.contains(REDELIVERED_INTENT)) origin.add(REDELIVERED_INTENT);
            add(uses, op, "reader", "input_read", edge.id(), read.getter(), null,
                    List.of(), origin);
            add(uses, op, "consumer", "getter_receiver", edge.id(), read.getter(), 0,
                    List.of(), receiver);
        }
        var targets = candidateTargets(edge, op, state, focus);
        var result = invokeResult(method, op, state, context, focus, targets);
        int next = method.control().index(op.offset()) + 1;
        if (next >= method.ops().size() || method.ops().get(next).opcode() != Opcode.MOVE_RESULT) {
            add(uses, op, "boundary", "call_result", edge.id(), edge.site().target_method(), null,
                    List.of("result_discarded"), result);
        }
        boolean modeled = isModeled(edge);
        if (modeled) {
            for (int word = 0; word < op.regs().length; word++) {
                add(uses, op, "consumer", "modeled_call", edge.id(), edge.site().target_method(),
                        word, List.of(), values(state, op.regs()[word]));
            }
            add(uses, op, "forwarding", "modeled_return", edge.id(), edge.site().target_method(),
                    null, List.of(), operands(op, state, 0));
        }
        var unresolved = new LinkedHashSet<>(edge.unresolved());
        for (String target : targets) {
            var callee = methods.get(target);
            if (callee == null) {
                unresolved.add("target_without_code");
                continue;
            }
            if (callee.argumentWords() != op.regs().length) {
                unresolved.add("argument_layout_mismatch");
                continue;
            }
            var invoked = focus.invoke(context, edge, target, op, state);
            var summary = focus.results.get(invoked);
            if (summary != null) {
                for (int word = 0; word < op.regs().length; word++) {
                    var value = new HashSet<>(values(state, op.regs()[word]));
                    int argumentWord = word;
                    value.removeIf(atom -> atom.readId() == null
                            || !summary.usedInputSlots().contains(Atom.inputSlot(atom.readId(), argumentWord)));
                    add(uses, op, "forwarding", "call_argument", edge.id(), target, word, List.of(), value);
                }
                add(uses, op, "forwarding", "call_return", edge.id(), target, null, List.of(),
                        atCaller(summary.returned(), op, state));
            }
        }
        if ((!modeled && targets.isEmpty())
                || unresolved.stream().anyMatch(reason -> !modeled || !reason.equals("external_method"))) {
            if (unresolved.isEmpty()) {
                unresolved.add("unresolved_target");
            }
            for (int word = 0; word < op.regs().length; word++) {
                var value = values(state, op.regs()[word]);
                add(uses, op, "consumer", "unresolved_call", edge.id(), edge.site().target_method(), word,
                        List.of(), value);
                add(uses, op, "boundary", "unresolved_call", edge.id(), edge.site().target_method(), word,
                        List.copyOf(unresolved), value);
            }
        }
    }

    private static Set<Atom> operands(DexCode.Op op, Map<Integer, Set<Atom>> state, int start) {
        var values = new HashSet<Atom>();
        for (int i = start; i < op.regs().length; i++) {
            values.addAll(values(state, op.regs()[i]));
        }
        return values;
    }

    private static void add(List<Use> uses, DexCode.Op op, String role, String operation, String edge,
                            String target, Integer word, List<String> reasons, Set<Atom> values) {
        // Type and Intent markers alone cannot produce evidence or a used argument summary.
        if (values.stream().anyMatch(atom -> atom.readId() != null)) {
            uses.add(new Use(op, role, operation, edge, target, word, reasons, values));
        }
    }

    private Artifact artifact() {
        var traces = new LinkedHashMap<String, List<RootTrace>>();
        reads.reads().forEach(read -> traces.put(read.id(), new ArrayList<>()));
        var coverage = new ArrayList<Coverage>();
        var evidence = new LinkedHashMap<LocatedUse, Evidence>();
        int totalRoots = graph.roots().size();
        var progress = new DexStage.Progress("Building value-flow evidence by root", totalRoots);
        int analyzedRoots = 0;
        int rootNumber = 0;
        for (var root : graph.roots()) {
            rootNumber++;
            var unresolved = root.edge_ids().stream().filter(id -> !edges.get(id).unresolved().isEmpty()).toList();
            var callbacks = root.callbacks().stream().filter(callback -> !callback.status().equals("resolved")).toList();
            coverage.add(new Coverage(root.component(), root.entry_method_ids(), root.reachable_method_ids().size(),
                    root.edge_ids().size(), unresolved, callbacks));
            var rootReads = reads.reads().stream().filter(read -> read.roots().contains(root.component())).toList();
            if (rootReads.isEmpty()) {
                progress.step();
                continue;
            }
            var references = new HashMap<String, Set<String>>();
            var paths = new HashMap<String, Set<EntryPath>>();
            String progressLabel = "Root " + rootNumber + "/" + totalRoots + " · " + root.component()
                    + " · Analyzing callbacks";
            analyzeEntries(root, evidence, references, paths, progressLabel);
            analyzedRoots++;
            for (var read : rootReads) {
                var entryPaths = paths.get(read.id());
                if (entryPaths != null) {
                    traces.get(read.id()).add(new RootTrace(root.component(), List.copyOf(references.get(read.id())),
                            List.copyOf(entryPaths)));
                }
            }
            progress.step();
        }
        progress.report();
        DexStage.Progress.report("Analyzed value-flow roots", analyzedRoots, "-");
        var result = traces.entrySet().stream().map(entry -> new Trace(entry.getKey(), entry.getValue())).toList();
        return new Artifact(1, graph.apk_sha256(), "incoming_activity_intents", result,
                List.copyOf(evidence.values()), coverage, List.of(
                "Reachability starts at configured activity entries and follows explicit DEX invocations.",
                "Reflection, native code, dynamic loading, implicit class initialization, and framework-managed "
                        + "callbacks can hide paths.",
                "Dispatch candidates and branch alternatives may belong to different runtime paths.",
                "Field flows join writes across possible paths for static fields and the current activity instance.",
                "Independent lifecycle callbacks are analyzed from the foreground activity state. "
                        + "Repeated or framework-managed callback sequences can hide paths.",
                "Opaque calls, unmodeled Intent copies and container writes, and interprocedural exceptions "
                        + "can stop propagation."), reportCalls(evidence.values()));
    }

    private Map<String, ReportCall> reportCalls(Iterable<Evidence> evidence) {
        var result = new LinkedHashMap<String, ReportCall>();
        var byMethod = new LinkedHashMap<String, Set<String>>();
        for (var row : evidence) {
            if (row.edge_id() != null && row.target() != null
                    && (QUERY_PARAMETER.equals(row.target()) || WEBVIEW_DESTINATIONS.contains(row.target()))) {
                byMethod.computeIfAbsent(row.method_id(), ignored -> new LinkedHashSet<>()).add(row.edge_id());
            }
        }
        for (var entry : byMethod.entrySet()) {
            var method = methods.get(entry.getKey());
            var paths = new ReportPaths(method);
            var destinations = entry.getValue().stream().map(id -> edges.get(id).site())
                    .filter(site -> site.target_method() != null && WEBVIEW_DESTINATIONS.contains(site.target_method()))
                    .map(DexStage.Invoke::instruction_offset).toList();
            var guards = paths.guardsFor(destinations);
            for (String id : entry.getValue()) {
                var site = edges.get(id).site();
                int offset = site.instruction_offset();
                if (QUERY_PARAMETER.equals(site.target_method())) {
                    var op = method.ops().get(method.control().index(offset));
                    if (op.regs().length == 2 && !op.mnemonic().startsWith("invoke-static")) {
                        String key = paths.literalBefore(offset, op.regs()[1]);
                        if (key != null) result.put(id, new ReportCall(key, List.of()));
                    }
                } else if (guards.containsKey(offset)) {
                    result.put(id, new ReportCall(null, guards.get(offset)));
                }
            }
        }
        return result;
    }

    private class ReportPaths {
        private final Method method;
        private final Map<Integer, Set<Integer>> predecessors = new HashMap<>();

        ReportPaths(Method method) {
            this.method = method;
            for (var op : method.ops()) {
                for (int next : method.control().normal(op.offset())) {
                    predecessors.computeIfAbsent(next, ignored -> new HashSet<>()).add(op.offset());
                }
                for (int next : method.control().exceptional(op.offset())) {
                    // A handler sees the pre-instruction register state.
                    predecessors.computeIfAbsent(next, ignored -> new HashSet<>()).add(-1);
                }
            }
        }

        private int previous(int offset) {
            var incoming = predecessors.getOrDefault(offset, Set.of());
            return offset != method.ops().get(0).offset() && incoming.size() == 1 ? incoming.iterator().next() : -1;
        }

        String literalBefore(int offset, int register) {
            var visited = new HashSet<Integer>();
            while (visited.add(offset) && (offset = previous(offset)) >= 0) {
                var op = method.ops().get(method.control().index(offset));
                if (op.opcode() == Opcode.UNKNOWN) return null;
                if (op.regs().length == 0 || !DexCode.writesRegister(op.raw())) continue;
                if (writesWide(op) && op.regs()[0] + 1 == register) return null;
                if (op.regs()[0] != register) continue;
                if (op.opcode() == Opcode.MOVE || op.opcode() == Opcode.MOVE_OBJECT) {
                    register = op.regs()[1];
                    continue;
                }
                return op.stringLiteral();
            }
            return null;
        }

        Map<Integer, List<Guard>> guardsFor(List<Integer> destinations) {
            if (destinations.isEmpty() || method.ops().stream().anyMatch(op -> op.opcode() == Opcode.UNKNOWN)) {
                return Map.of();
            }
            var guards = new HashMap<Integer, List<Guard>>();
            for (var branch : method.ops()) {
                boolean takenMeansTrue = branch.mnemonic().equals("if-nez");
                if (!takenMeansTrue && !branch.mnemonic().equals("if-eqz")) continue;
                int moveOffset = previous(branch.offset());
                if (moveOffset < 0) continue;
                var move = method.ops().get(method.control().index(moveOffset));
                if (move.raw() != 0x0a || move.regs()[0] != branch.regs()[0]) continue;
                var invoke = sites.getOrDefault(method.index().id(), Map.of()).get(previous(moveOffset));
                if (invoke == null || invoke.site().target_method() == null
                        || !invoke.site().target_method().endsWith(")Z")
                        || invoke.site().opcode().startsWith("invoke-polymorphic")) continue;
                var successors = method.control().normal(branch.offset());
                if (successors.size() != 2) continue;
                var bypassing = reachable(method.ops().get(0).offset(), branch.offset());
                if (destinations.stream().allMatch(bypassing::contains)) continue;
                // Compare the two arms before any later evaluation of the same predicate.
                var taken = reachable(successors.get(0), branch.offset());
                var fallthrough = reachable(successors.get(1), branch.offset());
                for (int destination : destinations) {
                    boolean reachedOnTaken = taken.contains(destination);
                    if (!bypassing.contains(destination) && reachedOnTaken != fallthrough.contains(destination)) {
                        guards.computeIfAbsent(destination, ignored -> new ArrayList<>())
                                .add(new Guard(invoke.id(), reachedOnTaken == takenMeansTrue));
                    }
                }
            }
            return guards;
        }

        private Set<Integer> reachable(int start, int stop) {
            var found = new HashSet<Integer>();
            var pending = new ArrayDeque<Integer>();
            pending.add(start);
            while (!pending.isEmpty()) {
                int offset = pending.removeFirst();
                if (offset == stop || !found.add(offset)) continue;
                pending.addAll(method.control().normal(offset));
                pending.addAll(method.control().exceptional(offset));
            }
            return found;
        }
    }

    private void analyzeEntries(Root root, Map<LocatedUse, Evidence> evidence,
                                Map<String, Set<String>> references, Map<String, Set<EntryPath>> paths,
                                String progressLabel) {
        var activityDispatch = new ActivityDispatch(root.implementation());
        var foreground = new Focus(activityDispatch);
        Set<Atom> stored = Set.of(LAUNCH_INTENT);
        var entries = root.entry_method_ids().stream().filter(methods::containsKey).toList();
        var startup = List.of("<init>", "onCreate", "onStart", "onRestoreInstanceState", "onPostCreate",
                "onResume", "onPostResume");
        var followups = Map.of("onRestart", List.of("onStart", "onResume", "onPostResume"),
                "onNewIntent", List.of("onResume", "onPostResume"));
        var callbackCounts = new HashMap<String, Integer>();
        for (String entry : entries) {
            callbackCounts.merge(callbackName(entry), 1, Integer::sum);
        }
        int totalCallbacks = entries.size();
        for (var followup : followups.entrySet()) {
            int triggers = callbackCounts.getOrDefault(followup.getKey(), 0);
            for (String callback : followup.getValue()) {
                totalCallbacks += triggers * callbackCounts.getOrDefault(callback, 0);
            }
        }
        var progress = new DexStage.Progress(progressLabel, totalCallbacks);
        for (String callback : startup) {
            Set<Atom> combined = new HashSet<>();
            boolean found = false;
            for (String entry : entries) {
                if (!callbackName(entry).equals(callback)) continue;
                found = true;
                combined.addAll(analyzeEntry(entry, callback.equals("<init>") ? Set.of() : stored,
                        foreground, evidence, references, paths));
                progress.step();
            }
            if (found && !callback.equals("<init>")) stored = Set.copyOf(combined);
        }
        for (String entry : entries) {
            String name = callbackName(entry);
            if (startup.contains(name)) continue;
            var branch = new Focus(activityDispatch);
            branch.fields.putAll(foreground.fields);
            branch.readsTrackedField.addAll(foreground.readsTrackedField);
            var updated = analyzeEntry(entry, stored, branch, evidence, references, paths);
            progress.step();
            for (String following : followups.getOrDefault(name, List.of())) {
                Set<Atom> combined = new HashSet<>();
                boolean found = false;
                for (String resume : entries) {
                    if (!callbackName(resume).equals(following)) continue;
                    found = true;
                    combined.addAll(analyzeEntry(resume, updated, branch, evidence, references, paths));
                    progress.step();
                }
                if (found) updated = Set.copyOf(combined);
            }
        }
        progress.report();
    }

    private static String callbackName(String method) {
        int start = method.indexOf("->") + 2;
        return method.substring(start, method.indexOf('(', start));
    }

    private Set<Atom> analyzeEntry(String id, Set<Atom> stored, Focus focus, Map<LocatedUse, Evidence> evidence,
                                   Map<String, Set<String>> references, Map<String, Set<EntryPath>> paths) {
        var method = methods.get(id);
        var args = new ArrayList<Set<Atom>>();
        for (int word = 0; word < method.argumentWords(); word++) {
            args.add(Set.of());
        }
        if ((method.index().access_flags() & STATIC) == 0) args.set(0, Set.of(ACTIVITY_INSTANCE, EXACT_ACTIVITY));
        if (method.index().signature().startsWith("onNewIntent(" + INTENT) && args.size() > 1) {
            args.set(1, Set.of(REDELIVERED_INTENT));
        }
        var entry = new Context(id, List.copyOf(args), stored);
        focus.run(entry);
        for (var item : focus.results.entrySet()) {
            String methodId = item.getKey().method();
            var usedReads = new HashSet<String>();
            for (var use : item.getValue().uses()) {
                if (use.operation().equals("assignment")) continue;
                for (var atom : use.values()) {
                    if (atom.kind() == Kind.READ) usedReads.add(atom.readId());
                }
            }
            for (var use : item.getValue().uses()) {
                var readIds = use.values().stream().filter(atom -> atom.kind() == Kind.READ)
                        .map(Atom::readId).filter(usedReads::contains).sorted().toList();
                if (readIds.isEmpty()) continue;
                var location = new LocatedUse(methodId, use.op().offset(), use.role() + ":" + use.operation(),
                        use.edge(), use.target(), use.word());
                var row = evidence.computeIfAbsent(location, ignored -> evidence(methodId, use, evidence.size()));
                for (String read : readIds) {
                    references.computeIfAbsent(read, ignored -> new LinkedHashSet<>()).add(row.id());
                    if (use.operation().equals("input_read")) {
                        var entryPaths = paths.computeIfAbsent(read, ignored -> new LinkedHashSet<>());
                        if (use.values().contains(LAUNCH_INTENT)) {
                            entryPaths.add(focus.path(item.getKey(), "launch_intent"));
                        }
                        if (use.values().contains(REDELIVERED_INTENT)) {
                            entryPaths.add(focus.path(item.getKey(), "redelivered_intent"));
                        }
                    }
                }
            }
        }
        var storedIntent = withoutInputSlots(focus.results.get(entry).storedIntent());
        focus.resetCalls();
        return storedIntent;
    }

    private Evidence evidence(String id, Use use, int sequence) {
        var method = indexes.get(id);
        var op = use.op();
        var control = methods.get(id).control();
        return new Evidence("flow:" + (sequence + 1), use.role(), use.operation(), id, method.dex_file(),
                method.dex_header_offset(), op.offset(), op.fileOffset(), op.mnemonic(), op.regs(),
                control.normal(op.offset()), control.exceptional(op.offset()),
                use.edge(), use.target(), use.word(), use.reasons());
    }
}
