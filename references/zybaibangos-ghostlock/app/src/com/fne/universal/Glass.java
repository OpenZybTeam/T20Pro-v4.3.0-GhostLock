package com.fne.universal;

import android.content.Context;
import android.graphics.Canvas;
import android.graphics.Paint;
import android.graphics.RadialGradient;
import android.graphics.Shader;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.LayerDrawable;
import android.view.View;
import android.view.animation.Interpolator;

/**
 * 液态玻璃视觉 + 弹簧动画（v3.4）。
 *
 * 动画参数取自 KernelSU 主线 v3.3.0 的 PagerNavigationSpring.kt：
 *   spring(stiffness = 322.2f, dampingRatio = 32.31f / (2*sqrt(322.2f)))  → ζ ≈ 0.9
 * 这里用 View 层的阻尼谐振子解析解复刻同一手感（略带回弹的柔性停靠）。
 * 液态玻璃参考同版本 ui/component/liquid/（backdrop + vibrancy + 内阴影）的
 * 分层做法：外缘微阴影 + 半透明渐变面 + 顶部高光，配背景彩色光斑。
 */
final class Glass {

    private Glass() {}

    // ---------------------------------------------------------------- 弹簧

    /** KSU v3.3.0 PagerNavigationSpringSpec 同源参数（ζ≈0.9、ω=√322.2）。 */
    public static final class Spring implements Interpolator {
        private final double zeta, omega, wd;

        public Spring() { this(322.2f, (float) (32.31f / (2f * Math.sqrt(322.2f)))); }

        public Spring(float stiffness, float dampingRatio) {
            zeta = dampingRatio;
            omega = Math.sqrt(stiffness);
            wd = omega * Math.sqrt(Math.max(0.0, 1 - zeta * zeta));
        }

        @Override
        public float getInterpolation(float t) {
            double window = 2 * Math.PI / omega * 1.35;   // 归一化到约 1.35 个阻尼周期
            double time = t * window;
            double e = Math.exp(-zeta * omega * time);
            double x;
            if (wd < 1e-6) {
                // 临界阻尼/过阻尼：退化为 (1+ωt)e^{-ωt}，避免 wd=0 除零 → NaN 闪退
                x = e * (1.0 + omega * time);
            } else {
                x = e * (Math.cos(wd * time) + (zeta * omega / wd) * Math.sin(wd * time));
            }
            float v = (float) (1 - x);
            if (Float.isNaN(v) || Float.isInfinite(v)) return t;
            return v < 0f ? 0f : (v > 1.15f ? 1.15f : v);   // 允许轻微回弹，夹掉野值
        }
    }

    // ---------------------------------------------------------------- 玻璃面

    /** 液态玻璃卡：外缘 1px 暗描边 + 半透明渐变面（顶亮底透）。 */
    public static Drawable card(Context ctx, int radiusPx) {
        return card(ctx, radiusPx, 0xF9FFFFFF, 0xE8FFFFFF);
    }

    /** 液态玻璃卡（带色相）：tint 与白色渐变混合，用于三态状态卡。 */
    public static Drawable card(Context ctx, int radiusPx, int topColor, int bottomColor) {
        GradientDrawable edge = new GradientDrawable();
        edge.setCornerRadius(radiusPx);
        edge.setColor(0x16000000);
        GradientDrawable fill = new GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM, new int[]{topColor, bottomColor});
        fill.setCornerRadius(Math.max(1, radiusPx - dp(ctx, 1)));
        LayerDrawable ld = new LayerDrawable(new Drawable[]{edge, fill});
        int i = dp(ctx, 1);
        ld.setLayerInset(1, i, i, i, i);
        return ld;
    }

    /** 按钮玻璃面：颜色 → 稍深同色渐变 + 顶部高光条。 */
    public static Drawable button(Context ctx, int radiusPx, int color) {
        int dark = darken(color, 0.86f);
        GradientDrawable edge = new GradientDrawable();
        edge.setCornerRadius(radiusPx);
        edge.setColor(darken(color, 0.72f));
        GradientDrawable fill = new GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM, new int[]{color, dark});
        fill.setCornerRadius(Math.max(1, radiusPx - dp(ctx, 1)));
        GradientDrawable shine = new GradientDrawable(
                GradientDrawable.Orientation.TOP_BOTTOM,
                new int[]{0x38FFFFFF, 0x00FFFFFF});
        shine.setCornerRadius(Math.max(1, radiusPx - dp(ctx, 1)));
        LayerDrawable ld = new LayerDrawable(new Drawable[]{edge, fill, shine});
        int i = dp(ctx, 1);
        ld.setLayerInset(1, i, i, i, i);
        ld.setLayerInset(2, i, i, i, dp(ctx, Math.max(6, radiusPx / 2)));
        return ld;
    }

    /** 背景光斑层：柔和渐变底 + 低饱和大光斑（liquid/vibrancy 取色思路）。 */
    public static final class Blobs extends View {
        private final Paint paint = new Paint(Paint.ANTI_ALIAS_FLAG);

        public Blobs(Context ctx) { super(ctx); }

        @Override
        protected void onDraw(Canvas canvas) {
            int w = getWidth(), h = getHeight();
            if (w <= 0 || h <= 0) return;
            GradientDrawable base = new GradientDrawable(
                    GradientDrawable.Orientation.TOP_BOTTOM,
                    new int[]{0xFFF4F7FB, 0xFFE9EDF4});
            base.setBounds(0, 0, w, h);
            base.draw(canvas);
            blob(canvas, w * 0.88f, h * 0.06f, w * 0.60f, 0x2E36D167);
            blob(canvas, w * 0.06f, h * 0.32f, w * 0.55f, 0x260D84FF);
            blob(canvas, w * 0.82f, h * 0.74f, w * 0.62f, 0x22F5A623);
            blob(canvas, w * 0.22f, h * 1.02f, w * 0.55f, 0x1EA78BFA);
        }

        private void blob(Canvas canvas, float cx, float cy, float r, int color) {
            paint.setShader(new RadialGradient(cx, cy, r, color, 0x00000000,
                    Shader.TileMode.CLAMP));
            canvas.drawCircle(cx, cy, r, paint);
        }
    }

    // ---------------------------------------------------------------- 工具

    static int darken(int color, float f) {
        int a = (color >>> 24) & 0xFF;
        int r = (int) (((color >> 16) & 0xFF) * f);
        int g = (int) (((color >> 8) & 0xFF) * f);
        int b = (int) ((color & 0xFF) * f);
        return (a << 24) | (r << 16) | (g << 8) | b;
    }

    /** 颜色向白混合，f=0 全白、f=1 原色。 */
    static int mixWhite(int color, float f) {
        int a = (color >>> 24) & 0xFF;
        int r = (int) (255 + (((color >> 16) & 0xFF) - 255) * f);
        int g = (int) (255 + (((color >> 8) & 0xFF) - 255) * f);
        int b = (int) (255 + ((color & 0xFF) - 255) * f);
        return (a << 24) | (r << 16) | (g << 8) | b;
    }

    private static int dp(Context ctx, int v) {
        return (int) (v * ctx.getResources().getDisplayMetrics().density);
    }
}
