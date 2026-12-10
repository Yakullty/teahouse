import type { GlobalThemeOverrides } from 'naive-ui'

const fontFamily =
  "-apple-system, BlinkMacSystemFont, 'PingFang SC', 'Microsoft YaHei', 'Noto Sans CJK SC', sans-serif"

const componentOverrides: GlobalThemeOverrides = {
  Button: {
    heightSmall: '30px',
    heightMedium: '34px',
    borderRadiusSmall: '8px',
    borderRadiusMedium: '8px',
    fontSizeSmall: '13px',
    fontSizeMedium: '13px'
  },
  Input: {
    heightSmall: '30px',
    heightMedium: '34px',
    borderRadius: '8px',
    fontSizeSmall: '13px',
    fontSizeMedium: '13px',
    paddingSmall: '0 10px',
    paddingMedium: '0 10px'
  },
  Radio: {
    buttonHeightSmall: '30px',
    buttonHeightMedium: '32px',
    buttonBorderRadius: '8px',
    fontSizeSmall: '13px',
    fontSizeMedium: '13px'
  },
  Select: {
    menuBoxShadow: 'var(--shadow-float)',
    peers: {
      InternalSelection: {
        textColor: 'var(--text-1)',
        fontSizeMedium: '13px'
      }
    }
  },
  Switch: {
    railHeightMedium: '20px',
    railWidthMedium: '38px',
    buttonHeightMedium: '16px',
    buttonWidthMedium: '16px'
  }
}

export const teahouseLightThemeOverrides: GlobalThemeOverrides = {
  ...componentOverrides,
  common: {
    primaryColor: '#07c160',
    primaryColorHover: '#06ad56',
    primaryColorPressed: '#059e4e',
    primaryColorSuppl: '#07c160',
    infoColor: '#07c160',
    infoColorHover: '#06ad56',
    infoColorPressed: '#059e4e',
    infoColorSuppl: '#07c160',
    textColorBase: '#191919',
    textColor1: '#191919',
    textColor2: '#666666',
    textColor3: '#8a8a8a',
    placeholderColor: '#767676',
    borderColor: '#d9d9d9',
    dividerColor: '#e5e5e5',
    bodyColor: '#ffffff',
    cardColor: '#ffffff',
    modalColor: '#ffffff',
    popoverColor: '#ffffff',
    inputColor: '#ffffff',
    hoverColor: '#e9e9e9',
    pressedColor: '#d2d2d2',
    fontFamily,
    borderRadius: '12px',
    borderRadiusSmall: '8px',
    fontSize: '13px',
    heightSmall: '30px',
    heightMedium: '34px'
  }
}

export const teahouseDarkThemeOverrides: GlobalThemeOverrides = {
  ...componentOverrides,
  common: {
    primaryColor: '#07c160',
    primaryColorHover: '#2bce74',
    primaryColorPressed: '#06ad56',
    primaryColorSuppl: '#07c160',
    infoColor: '#07c160',
    infoColorHover: '#2bce74',
    infoColorPressed: '#06ad56',
    infoColorSuppl: '#07c160',
    textColorBase: '#d6d6d6',
    textColor1: '#d6d6d6',
    textColor2: '#a0a0a0',
    textColor3: '#8a8a8a',
    placeholderColor: '#8a8a8a',
    borderColor: '#3a3a3a',
    dividerColor: '#2a2a2a',
    bodyColor: '#111111',
    cardColor: '#191919',
    modalColor: '#191919',
    popoverColor: '#191919',
    inputColor: '#1e1e1e',
    hoverColor: '#2a2a2a',
    pressedColor: '#333333',
    fontFamily,
    borderRadius: '12px',
    borderRadiusSmall: '8px',
    fontSize: '13px',
    heightSmall: '30px',
    heightMedium: '34px'
  }
}
