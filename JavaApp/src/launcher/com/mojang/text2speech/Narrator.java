package com.mojang.text2speech;

public interface Narrator {
    // text2speech 1.10.x (Minecraft 1.12)
    default void say(final String msg) {
        say(msg, true);
    }

    // text2speech 1.11.x - 1.17.x
    default void say(final String msg, final boolean interrupt) {
        say(msg, interrupt, 1.0f);
    }

    // text2speech 1.18.x and later
    default void say(final String msg, final boolean interrupt, final float volume) {
    }

    void clear();

    default boolean active() {
        return false;
    }

    void destroy();

    static Narrator getNarrator() {
        return new NarratorDummy();
    }

    static void setJNAPath(String sep) {
        System.setProperty("jna.library.path", System.getProperty("jna.library.path") + sep + "./src/natives/resources/");
        System.setProperty("jna.library.path", System.getProperty("jna.library.path") + sep + System.getProperty("java.library.path"));
    }
}
