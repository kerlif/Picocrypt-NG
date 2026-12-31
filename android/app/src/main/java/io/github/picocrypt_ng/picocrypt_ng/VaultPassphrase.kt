package io.github.picocrypt_ng.picocrypt_ng

import java.security.SecureRandom

/**
 * Vault passphrase generation and creation policy.
 *
 * Six words drawn uniformly with [SecureRandom] from a 512-word list
 * give 54 bits of entropy, behind Argon2id (64 MiB, 3 passes) in the
 * vault slot. The list is public by design; secrecy is the draw.
 */
object VaultPassphrase {
    const val WORD_COUNT = 6

    /** Minimum length for a new vault password (real or decoy). */
    const val MIN_LENGTH = 16

    fun isAcceptable(password: String): Boolean = password.length >= MIN_LENGTH

    fun generate(random: SecureRandom = SecureRandom()): String =
        (1..WORD_COUNT).joinToString("-") { WORDS[random.nextInt(WORDS.size)] }

    internal val WORDS: List<String> = listOf(
        "cat", "dog", "horse", "bird", "fish", "lion", "tiger", "bear",
        "wolf", "fox", "deer", "rabbit", "mouse", "snake", "frog", "duck",
        "eagle", "owl", "shark", "whale", "bee", "ant", "butterfly", "spider",
        "turtle", "monkey", "elephant", "giraffe", "zebra", "panda", "camel", "donkey",
        "goat", "sheep", "pig", "chicken", "river", "mountain", "forest", "desert",
        "ocean", "island", "valley", "lake", "cliff", "cave", "beach", "jungle",
        "meadow", "glacier", "volcano", "canyon", "waterfall", "stream", "pond", "hill",
        "plain", "coast", "harbor", "apple", "banana", "orange", "grape", "lemon",
        "peach", "pear", "melon", "cherry", "mango", "bread", "cheese", "honey",
        "milk", "coffee", "tea", "sugar", "salt", "pepper", "rice", "wheat",
        "corn", "potato", "tomato", "onion", "garlic", "carrot", "olive", "almond",
        "walnut", "date", "fig", "plum", "table", "chair", "door", "window",
        "key", "lock", "book", "pen", "paper", "clock", "lamp", "mirror",
        "bottle", "box", "bag", "basket", "rope", "chain", "wheel", "bridge",
        "tower", "castle", "house", "tent", "boat", "train", "plane", "bicycle",
        "camera", "phone", "computer", "city", "village", "market", "garden", "park",
        "school", "hospital", "museum", "library", "theater", "station", "airport", "farm",
        "field", "road", "street", "square", "palace", "temple", "mosque", "church",
        "cottage", "cabin", "lighthouse", "windmill", "barn", "red", "blue", "green",
        "yellow", "purple", "pink", "brown", "black", "white", "gray", "gold",
        "silver", "copper", "bronze", "iron", "steel", "wood", "stone", "glass",
        "plastic", "leather", "cotton", "silk", "wool", "marble", "crystal", "diamond",
        "ruby", "pearl", "ivory", "amber", "run", "jump", "swim", "climb",
        "dance", "sing", "read", "write", "build", "carry", "catch", "throw",
        "push", "pull", "open", "close", "watch", "listen", "speak", "smile",
        "laugh", "travel", "wander", "gather", "harvest", "plant", "water", "paint",
        "draw", "cook", "bake", "happy", "brave", "calm", "clever", "gentle",
        "honest", "kind", "proud", "quiet", "rapid", "silent", "steady", "strong",
        "swift", "tender", "vivid", "warm", "cool", "bright", "dark", "deep",
        "high", "low", "wide", "narrow", "round", "sharp", "smooth", "rough",
        "soft", "hard", "light", "heavy", "head", "hand", "eye", "ear",
        "nose", "mouth", "tooth", "tongue", "neck", "shoulder", "arm", "finger",
        "leg", "foot", "knee", "heart", "brain", "bone", "skin", "hair",
        "face", "chin", "cheek", "forehead", "wrist", "ankle", "elbow", "chest",
        "back", "waist", "thumb", "nail", "kitchen", "bedroom", "bathroom", "hallway",
        "stairs", "roof", "floor", "wall", "ceiling", "curtain", "carpet", "sofa",
        "shelf", "drawer", "closet", "oven", "fridge", "sink", "shower", "towel",
        "soap", "toothbrush", "pillow", "blanket", "mattress", "candle", "fireplace", "balcony",
        "terrace", "attic", "basement", "porch", "car", "bus", "truck", "motorcycle",
        "airplane", "helicopter", "ship", "sailboat", "canoe", "kayak", "submarine", "rocket",
        "tram", "taxi", "van", "tractor", "ambulance", "firetruck", "carriage", "sled",
        "wagon", "ferry", "yacht", "glider", "balloon", "scooter", "wheelchair", "stroller",
        "guitar", "piano", "violin", "trumpet", "drum", "flute", "harp", "cello",
        "banjo", "accordion", "harmonica", "clarinet", "saxophone", "oboe", "horn", "bell",
        "whistle", "song", "melody", "rhythm", "harmony", "chorus", "concert", "painting",
        "sculpture", "poem", "novel", "story", "legend", "fable", "sun", "moon",
        "star", "cloud", "rain", "snow", "wind", "storm", "thunder", "lightning",
        "rainbow", "fog", "frost", "hail", "breeze", "sunrise", "sunset", "dawn",
        "dusk", "twilight", "eclipse", "comet", "meteor", "planet", "galaxy", "universe",
        "horizon", "aurora", "monsoon", "drought", "flood", "tree", "flower", "grass",
        "leaf", "root", "branch", "seed", "rose", "tulip", "daisy", "sunflower",
        "lavender", "jasmine", "mint", "basil", "rosemary", "thyme", "oak", "pine",
        "cedar", "palm", "bamboo", "cactus", "fern", "moss", "vine", "ivy",
        "barley", "oats", "rye", "hammer", "screw", "wrench", "pliers", "saw",
        "drill", "knife", "fork", "spoon", "plate", "bowl", "cup", "pot",
        "pan", "stove", "kettle", "broom", "bucket", "shovel", "rake", "hoe",
        "axe", "ladder", "needle", "thread", "button", "scissors", "doctor", "teacher",
        "farmer", "baker", "tailor", "carpenter", "painter", "singer", "writer", "poet",
        "judge", "lawyer", "soldier", "sailor", "pilot", "driver", "hunter", "fisher",
        "shepherd", "gardener", "blacksmith", "jeweler", "merchant", "banker", "clerk", "nurse",
        "engineer", "architect", "scientist", "musician", "actor", "truth", "courage", "wisdom",
        "freedom", "justice", "mercy", "honor", "glory", "victory", "peace", "dream",
        "hope", "faith", "charity", "patience", "kindness", "humility", "loyalty", "dignity",
        "grace", "virtue", "fortune", "destiny", "memory", "future", "past", "present",
    )
}
