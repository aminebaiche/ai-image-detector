# AI Image Detector

Is this image AI? Drop in a picture and check it for the hidden label or pattern that some AI tools leave behind.

**Try it: https://am1n3x.github.io/ai-image-detector/**

Free, no account, and your picture never leaves your device.

![Left: a picture that looks pure white. Right: the same picture with the contrast turned up, showing rows of cats.](docs/hidden-pattern.png)

We made this picture ourselves to show the idea. The left side looks pure white, but there are cats in it. Their pixels are darker by just 1 step out of 255, too little for your eyes to notice. Turn the contrast up and they appear.

AI models can hide a watermark in a similar way, usually with shapes that look more like noise than cats.

## What is a hidden pattern?

A picture is a big table of numbers. Each pixel has a value from 0 (black) to 255 (full brightness) for red, green and blue.

Change some of those numbers by 1 or 2 and nobody will notice. But if the changes follow a regular shape that repeats across the whole picture, a program can find them. That repeating shape is what we call a pattern.

A pattern can be there for two reasons:

- **On purpose:** it's an invisible watermark, added so the picture can be recognised later.
- **By accident:** AI models build pictures in small blocks, and that can leave faint traces.

From the outside, we can't always tell which one we're looking at.

## How do AI models add a watermark?

There are three main ways:

| When | How it works | How it's read |
|---|---|---|
| **After the picture is made** | A second program changes the pixels very slightly to hide a message. | A matching program, trained to find the message, reads it back. |
| **While the picture is made** | The last part of the AI model is retrained, so every picture it makes carries the same hidden signature. | The model's owner uses their own reader. |
| **Before the picture is made** | AI pictures often start from random noise. A secret shape is hidden in that noise, and the picture grows from it. | The process is run backwards to recover the noise and look for the shape. |

In most of these systems, only the owner has the key or the reader. To go deeper, see [this survey of watermarking for AI images](https://arxiv.org/abs/2510.02384).

Some tools also attach a **signed label** to the file, called Content Credentials (C2PA). It isn't hidden in the pixels. It's a note that says how the picture was made, with a digital signature.

## How does this tool do it?

It's a modest tool. It has no secret key and no AI model. It does three simple checks, all in your browser.

**1. Read the signed label.** If the file has one, the tool checks who signed it and whether the picture has changed since. This is the strongest evidence.

**2. Look for a small pattern.**
1. Blur the picture a little and subtract the blur. Only the faint detail is left.
2. Cut that detail into squares of 16 × 16 pixels.
3. Average the calmest squares together. The picture itself cancels out, and whatever repeats stays.
4. Compare the result with patterns we measured in AI pictures.

**3. Look for a large pattern.** This is a grid of faint blobs we found in some plain AI pictures. It repeats 14 times across a 1024-pixel picture. The tool measures how strong that exact rhythm is, compared with the rhythms next to it.

When a pattern matches, the tool draws it on top of your picture so you can see it.

## What it can't do

- **It only knows a few patterns.** We measured them on six AI pictures. Many AI pictures use other patterns, or none that we can find.
- **It can't read a watermark's secret message.** It only sees that something repeats.
- **It can miss.** Resizing, compressing or taking a screenshot can erase the pattern, and many apps remove the label.
- **"Nothing found" doesn't mean the picture is real.** And a pattern match is a clue, not proof.

## Run it on your computer

Everything is in one file, with nothing to install. Download `index.html` and open it in your browser.

To run the tests, you need [Node.js](https://nodejs.org):

```sh
node --test tests/label.test.mjs
```
