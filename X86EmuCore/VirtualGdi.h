#pragma once
#include <cstdint>
#include <vector>
#include <string>

class VirtualGdi
{
public:
    VirtualGdi(int width, int height);

    int Width() const  { return width_; }
    int Height() const { return height_; }

    void Clear(uint32_t color);
    void SetPixel(int x, int y, uint32_t color);
    void FillRect(int x, int y, int w, int h, uint32_t color);
    void TextOut(int x, int y, const std::string& text, uint32_t color);

    // BGRA (як у WriteableBitmap)
    const std::vector<uint8_t>& Pixels() const { return pixels_; }

private:
    void DrawChar(int x, int y, char c, uint32_t color);

    int width_, height_;
    std::vector<uint8_t> pixels_; // BGRA
};
