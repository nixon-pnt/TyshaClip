"""Available formats and styles. All options are free."""

def get_allowed_layouts() -> list[str]:
    """Opciones de diseño disponibles."""
    return ['📱 Vertical (Tracking)', '📱 Vertical Pro (Bordes Negros)', '📺 Horizontal', 'PiP (Face Overlay)', '🌫️ Podcast Blur', '🕹️ PiP (Esquinas + Blur)', '⚔️ Podcast Split', '🎮 Gamer Split']

def get_allowed_subtitle_styles() -> list[str]:
    """Estilos de subtítulos disponibles."""
    return ['🚫 Desactivado', '🎵 TikTok', '🎬 Cine', 'Normal (Caja)', '🖤 Clean Box', '🔥 Hormozi', '⚡ Flash Ultra', '💄 Beauty Box', '🎤 Karaoke Pro', '🟫 Minecraft']

def get_allowed_formats() -> list[str]:
    """Formatos de salida disponibles."""
    return ['9:16 (TikTok/Reels)', '16:9 (Horizontal/YT)', '1:1 (Cuadrado/LinkedIn)', '4:5 (Vertical Corto)']
