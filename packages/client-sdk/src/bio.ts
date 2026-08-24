/** 生物输入适配器抽象：SDK 核心不依赖摄像头/文件 API，终端自行实现采集。 */

import type { BioInput } from "./types.js";

export interface BiometricInputAdapter {
  /** simulated（fixture/固定样本）或 image（真实图像上传）。 */
  mode(): "simulated" | "image";
  /** 采集一次生物输入。实现方负责不持久化原始图像。 */
  capture(): Promise<BioInput>;
}

/** simulated 模式：固定 subject 样本（服务端标记为模拟数据）。 */
export class FixtureBioAdapter implements BiometricInputAdapter {
  constructor(private readonly fixtureSubjectId: string) {}

  mode(): "simulated" | "image" {
    return "simulated";
  }

  async capture(): Promise<BioInput> {
    return { fixture_subject_id: this.fixtureSubjectId };
  }
}

/** image 模式：由调用方注入 picker（相机/文件选择），核心保持平台无关。
 *  picker 返回 base64 字符串数组（1..5 张）。 */
export class ImagePickBioAdapter implements BiometricInputAdapter {
  constructor(
    private readonly pick: () => Promise<string[]>,
    private readonly maxImages = 5,
  ) {}

  mode(): "simulated" | "image" {
    return "image";
  }

  async capture(): Promise<BioInput> {
    const imgs = await this.pick();
    if (!imgs.length || imgs.length > this.maxImages) {
      throw new Error(`image mode requires 1..${this.maxImages} images`);
    }
    return { images_b64: imgs };
  }
}
